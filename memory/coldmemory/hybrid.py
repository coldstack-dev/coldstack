"""Optional CPU-only local ONNX bi-encoder dense index for ColdMemory hybrid retrieval.

Design invariants:
- Pure-Python stdlib ColdMemory works with zero external packages when hybrid is disabled or ONNX is absent.
- Hard-coded to CPUExecutionProvider (never CUDA/GPU).
- Security & suppression: every candidate is gated against live `corpus.has(key)` AND exact `note.sha256`
  at query time, and all hits still pass through Engine stale-note replacement and live disk SHA-256 re-read.
- Optional vector cache stores only (model_id, text_sha256) -> float16 vector in an owner-only 0600 file
  opened with O_NOFOLLOW; zero raw note text is persisted in the vector cache.
"""

import hashlib
import os
import stat
import statistics
from pathlib import Path


DEFAULT_QUERY_PREFIXES = (
    ("bge", "Represent this sentence for searching relevant passages: "),
    ("arctic", "Represent this sentence for searching relevant passages: "),
    ("e5", "query: "),
)


def available():
    """True when optional CPU-only ONNX dense retrieval dependencies are importable."""
    try:
        import numpy  # noqa: F401
        import onnxruntime  # noqa: F401
        import tokenizers  # noqa: F401
    except ImportError:
        return False
    return True


def _infer_query_prefix(model_path):
    lower = str(model_path).lower()
    for token, prefix in DEFAULT_QUERY_PREFIXES:
        if token in lower:
            return prefix
    return ""


def _resolve_model_files(model_dir):
    root = Path(model_dir).expanduser().resolve(strict=True)
    if root.is_file() and root.suffix == ".onnx":
        onnx_path = root
        tok_path = root.parent / "tokenizer.json"
        if not tok_path.is_file():
            tok_path = root.parent.parent / "tokenizer.json"
    else:
        onnx_path = None
        for candidate in ("model_quantized.onnx", "model_int8.onnx", "model.onnx", "onnx/model_quantized.onnx", "onnx/model.onnx"):
            path = root / candidate
            if path.is_file():
                onnx_path = path
                break
        tok_path = root / "tokenizer.json"
    if onnx_path is None or not onnx_path.is_file():
        raise FileNotFoundError(f"no ONNX model file found under {model_dir}")
    if not tok_path.is_file():
        raise FileNotFoundError(f"no tokenizer.json found under {model_dir}")
    return onnx_path, tok_path


def model_fingerprint(onnx_path, tok_path, max_length):
    """Hash the model, any external weight files beside it, and the tokenizer."""
    onnx_path = Path(onnx_path)
    weights = sorted(p for p in onnx_path.parent.iterdir() if p.name.startswith(onnx_path.name) and p.is_file())
    digest = hashlib.sha256(f"{max_length}".encode())
    for path in [*weights, Path(tok_path)]:
        with open(path, "rb") as stream:
            digest.update(path.name.encode() + b"\0" + hashlib.file_digest(stream, "sha256").digest())
    return digest.hexdigest()[:16]


def chunk_note(note, target_words=180, overlap_words=35):
    """Return (section, passage_text) pairs. A passage never spans two sections, so its citation is exact.
    Long sections become overlapping word windows."""
    prefix_parts = [note.title]
    if note.date and note.date not in note.title:
        prefix_parts.append(f"({note.date})")
    note_header = " ".join(p for p in prefix_parts if p).strip()

    raw_sections = []
    for section in note.sections:
        begin, heading, end = section
        body_lines = [line.strip() for line in note.lines[begin:end] if line.strip()]
        if not body_lines:
            continue
        text = "\n".join(body_lines)
        raw_sections.append((section, text, len(text.split())))

    if not raw_sections:
        return []

    if len(raw_sections) == 1 and raw_sections[0][2] <= target_words + 60:
        sec, text, _ = raw_sections[0]
        full = f"{note_header}\n{text}" if note_header and note_header not in text[:len(note_header) + 20] else text
        return [(sec, full)]

    chunks = []
    step = max(1, target_words - overlap_words)
    for sec, text, wcount in raw_sections:
        windows = [text]
        if wcount > target_words + 40:
            words_list = text.split()
            windows = []
            for pos in range(0, len(words_list), step):
                windows.append(" ".join(words_list[pos:pos + target_words]))
                if pos + target_words >= len(words_list):
                    break
        chunks += [(sec, f"{note_header}\n{window}" if note_header else window) for window in windows]
    return chunks


class OnnxBiEncoder:
    """CPU-only ONNX Runtime bi-encoder with length-bucketed batching and L2-normalized CLS/mean pooling."""

    def __init__(self, model_dir, *, query_prefix=None, max_length=256, threads=None, batch_size=64):
        import numpy as np
        import onnxruntime as ort
        from tokenizers import Tokenizer

        self._np = np
        self.onnx_path, self.tok_path = _resolve_model_files(model_dir)
        self.model_id = model_fingerprint(self.onnx_path, self.tok_path, max_length)
        self.model_bytes = self.onnx_path.stat().st_size
        self.max_length = int(max_length)
        self.batch_size = int(batch_size)
        self.query_prefix = _infer_query_prefix(self.onnx_path.parent) if query_prefix is None else query_prefix

        self.tokenizer = Tokenizer.from_file(str(self.tok_path))
        opts = ort.SessionOptions()
        opts.intra_op_num_threads = threads or min(os.cpu_count() or 1, 8)
        opts.inter_op_num_threads = 1
        opts.graph_optimization_level = ort.GraphOptimizationLevel.ORT_ENABLE_ALL
        opts.log_severity_level = 3
        self.session = ort.InferenceSession(
            str(self.onnx_path),
            sess_options=opts,
            providers=["CPUExecutionProvider"],
        )
        self._input_names = {inp.name for inp in self.session.get_inputs()}
        self._is_embedding_bag = "offsets" in self._input_names
        if not self._is_embedding_bag:
            self.tokenizer.enable_truncation(max_length=self.max_length)
            self.tokenizer.enable_padding(pad_id=0, pad_token="[PAD]")
        else:
            # Static EmbeddingBag models (e.g. potion-retrieval-32M) need no query prefix or padding
            if query_prefix is None:
                self.query_prefix = ""
        self._use_mean = "e5" in str(self.onnx_path).lower() or "minilm" in str(self.onnx_path).lower()
        sample = self._encode_batch(["warmup"])
        self.dim = int(sample.shape[1])

    def _encode_batch(self, texts):
        np = self._np
        encs = self.tokenizer.encode_batch(texts)
        if self._is_embedding_bag:
            ids = []
            offsets = []
            for enc in encs:
                offsets.append(len(ids))
                ids.extend(enc.ids if enc.ids else [0])
            pooled = self.session.run(
                None,
                {"input_ids": np.array(ids, dtype=np.int64), "offsets": np.array(offsets, dtype=np.int64)},
            )[0]
            pooled = pooled.astype(np.float32, copy=False)
            norms = np.linalg.norm(pooled, axis=1, keepdims=True)
            return pooled / np.maximum(norms, 1e-12)
        ids = np.array([e.ids for e in encs], dtype=np.int64)
        mask = np.array([e.attention_mask for e in encs], dtype=np.int64)
        feed = {"input_ids": ids, "attention_mask": mask}
        if "token_type_ids" in self._input_names:
            feed["token_type_ids"] = np.zeros_like(ids)
        hidden = self.session.run(None, feed)[0]
        if self._use_mean:
            mask_f = mask[:, :, None].astype(np.float32)
            pooled = (hidden * mask_f).sum(axis=1) / np.maximum(mask_f.sum(axis=1), 1e-9)
        else:
            pooled = hidden[:, 0, :]
        pooled = pooled.astype(np.float32, copy=False)
        norms = np.linalg.norm(pooled, axis=1, keepdims=True)
        return pooled / np.maximum(norms, 1e-12)

    def encode_query(self, query):
        text = f"{self.query_prefix}{query}" if self.query_prefix else query
        return self._encode_batch([text])[0]

    def encode_passages(self, texts):
        np = self._np
        if not texts:
            return np.zeros((0, self.dim), dtype=np.float32)
        if self._is_embedding_bag:
            step = max(self.batch_size, 512)
            if len(texts) <= step:
                return self._encode_batch(texts)
            parts = [self._encode_batch(texts[i:i + step]) for i in range(0, len(texts), step)]
            return np.vstack(parts)
        if len(texts) <= self.batch_size:
            return self._encode_batch(texts)
        # Sort by char length for bucketed batching (avoids padding short passages to max length)
        order = sorted(range(len(texts)), key=lambda i: len(texts[i]))
        out = np.empty((len(texts), self.dim), dtype=np.float32)
        for start in range(0, len(order), self.batch_size):
            batch_idx = order[start:start + self.batch_size]
            vecs = self._encode_batch([texts[i] for i in batch_idx])
            for pos, orig in enumerate(batch_idx):
                out[orig] = vecs[pos]
        return out


class VectorCache:
    """Owner-only content-addressed vector cache in an owner-only folder. Each record is a 16-byte text hash
    followed by one vector, so the file holds no note text and loading it runs no code."""

    def __init__(self, folder, model_id, dim, itemsize=2):
        self.path = Path(folder) / f"vectors-{model_id}-f{itemsize * 8}.bin"
        self.record = 16 + dim * itemsize
        self.entries = self._load()
        self.dirty = 0

    def _check_folder(self):
        info = os.stat(self.path.parent, follow_symlinks=False)
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
            raise ValueError("vector cache folder must be an owner-only directory")

    def _load(self):
        if not self.path.parent.exists():
            return {}
        self._check_folder()
        try:
            fd = os.open(self.path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        except FileNotFoundError:
            return {}
        except OSError as error:
            raise ValueError("vector cache must be an owner-only regular file") from error
        with open(fd, "rb") as stream:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
                raise ValueError("vector cache must be an owner-only regular file")
            data = stream.read()
        if len(data) % self.record:
            raise ValueError("vector cache is damaged")
        return {data[at:at + 16]: data[at + 16:at + self.record] for at in range(0, len(data), self.record)}

    def get(self, digest):
        return self.entries.get(digest)

    def put(self, digest, vec_f16_bytes):
        self.entries[digest] = vec_f16_bytes
        self.dirty += 1

    def save(self):
        if not self.dirty:
            return
        self.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        self._check_folder()
        import tempfile

        fd, temp = tempfile.mkstemp(dir=self.path.parent, prefix=f".{self.path.name}.")
        try:
            with open(fd, "wb") as stream:
                stream.writelines(digest + vec for digest, vec in self.entries.items())
            os.replace(temp, self.path)
        except BaseException:
            os.unlink(temp)
            raise
        self.dirty = 0


QUERY_MEMO = 128


def _text_digest(text):
    return hashlib.sha256(text.encode("utf-8", "replace")).digest()[:16]


class DenseIndex:
    """Live-verified, suppression-safe dense passage index backed by any encoder implementing
    `encode_query(str) -> float32[D]` and `encode_passages(list[str]) -> float32[N, D]`."""

    def __init__(self, encoder, *, cache_dir=None, target_words=180, overlap_words=35):
        try:
            import numpy as np
        except ImportError:
            np = None
        self._np = np
        self.encoder = encoder
        self.target_words = target_words
        self.overlap_words = overlap_words
        self.cache = VectorCache(cache_dir, encoder.model_id, encoder.dim, 2 if np is not None else 4) if cache_dir else None
        self.note_shas = {}  # key -> sha256
        self.note_chunks = {}  # key -> list of (section, vec)
        self.note_lines = {}  # key -> list of [one-line section, vec], filled on first meaning-only check
        self.matrix = self._stack([])
        self.meta = []  # list of (key, sha256, section)
        self.line_matrix = None
        self.line_meta = []
        self._query_memo = {}

    def _to_cache_bytes(self, vec):
        if self._np is not None:
            return self._np.asarray(vec, dtype=self._np.float16).tobytes()
        import array
        return array.array("f", vec).tobytes()

    def _from_cache_bytes(self, raw):
        if self._np is not None:
            return self._np.frombuffer(raw, dtype=self._np.float16).astype(self._np.float32)
        import array
        arr = array.array("f")
        arr.frombytes(raw)
        return list(arr)

    def _stack(self, vecs):
        np = self._np
        if np is None:
            return list(vecs)
        return np.vstack(vecs).astype(np.float32, copy=False) if len(vecs) else np.zeros((0, self.encoder.dim), dtype=np.float32)

    def _encode(self, texts):
        """Passage vectors for `texts`, read from the vector cache where present."""
        digests = [_text_digest(text) for text in texts]
        out = [self.cache.get(dig) if self.cache else None for dig in digests]
        out = [None if raw is None else self._from_cache_bytes(raw) for raw in out]
        todo = [i for i, vec in enumerate(out) if vec is None]
        if todo:
            for i, vec in zip(todo, self.encoder.encode_passages([texts[i] for i in todo])):
                out[i] = vec
                if self.cache:
                    self.cache.put(digests[i], self._to_cache_bytes(vec))
            if self.cache:
                self.cache.save()
        return out

    def sync(self, corpus):
        """Sync dense vectors strictly to live `corpus.notes`. Deleted/edited notes are purged immediately."""
        live_notes = corpus.notes
        removed = [k for k, sha in self.note_shas.items() if k not in live_notes or live_notes[k].sha256 != sha]
        for k in removed:
            self.note_shas.pop(k, None)
            self.note_chunks.pop(k, None)
            self.note_lines.pop(k, None)

        todo_notes = [(k, n) for k, n in live_notes.items() if k not in self.note_shas]
        if not removed and not todo_notes:
            return

        chunks = {key: chunk_note(note, self.target_words, self.overlap_words) for key, note in todo_notes}
        vecs = iter(self._encode([text for parts in chunks.values() for _, text in parts]))
        self.note_chunks.update((key, [(sec, next(vecs)) for sec, _ in parts]) for key, parts in chunks.items())
        self.note_shas.update((key, note.sha256) for key, note in todo_notes)

        all_vecs = []
        all_meta = []
        for key in live_notes:
            sha = self.note_shas.get(key)
            if sha != live_notes[key].sha256:
                continue
            for sec, vec in self.note_chunks.get(key, ()):
                all_vecs.append(vec)
                all_meta.append((key, sha, sec))

        self.matrix = self._stack(all_vecs)
        self.meta = all_meta
        self.line_matrix = None
        self._query_memo = {}

    def clear_memo(self):
        self._query_memo = {}

    def _dot(self, matrix, text):
        np = self._np
        q_vec = self._query_memo.get(text)
        if q_vec is None:
            if len(self._query_memo) >= QUERY_MEMO:
                self._query_memo = {}
            raw_q = self.encoder.encode_query(text)
            q_vec = self._query_memo[text] = np.asarray(raw_q, dtype=np.float32) if np is not None else list(raw_q)
        if np is not None:
            return matrix @ q_vec
        return [sum(a * b for a, b in zip(row, q_vec)) for row in matrix]

    def _scores(self, query):
        return self._dot(self.matrix, query)

    def _lines(self, corpus):
        """Every non-heading line of every synced note as its own vector, so a short answer line is not diluted by
        the rest of its note."""
        if self.line_matrix is None:
            live = corpus.notes
            fresh, texts = {}, []
            for key, sha in self.note_shas.items():
                note = live.get(key)
                if key in self.note_lines or note is None or note.sha256 != sha:
                    continue
                own = fresh[key] = []
                for begin, heading, end in note.sections:
                    for n in range(begin, end):
                        text = note.lines[n].strip()
                        if text and not text.startswith("#"):
                            own.append((n, heading, n + 1))
                            texts.append(text)
            vecs = iter(self._encode(texts))
            self.note_lines.update((key, [(sec, next(vecs)) for sec in secs]) for key, secs in fresh.items())
            self.line_meta = [(key, sha, sec) for key, sha in self.note_shas.items() for sec, _ in self.note_lines.get(key, ())]
            self.line_matrix = self._stack([vec for key in self.note_shas for _, vec in self.note_lines.get(key, ())])
        return self.line_matrix

    def lead(self, query, corpus):
        """Return (key, section, score, lead) for the best live note, where lead is how far its score is above the
        next note's, in standard deviations of all chunk scores. None when fewer than two notes are live."""
        top = self.search(query, corpus, 2, per_note=1)
        if len(top) < 2:
            return None
        scores = self._scores(query)
        spread = float(scores.std()) if self._np is not None else statistics.pstdev(scores)
        (best, key, section), (second, _, _) = top
        return key, section, float(best), (best - second) / spread if spread > 0 else 0.0

    def line_scores(self, text, corpus):
        """Similarity of `text` to every line, in the order of `line_meta`."""
        return self._dot(self._lines(corpus), text)

    def current_rows(self, corpus):
        """Indexes into `line_meta` of lines whose note is live, unchanged and not superseded."""
        self._lines(corpus)
        live = corpus.notes
        return [i for i, (key, sha, _) in enumerate(self.line_meta)
                if corpus.has(key) and live[key].sha256 == sha and not live[key].stale]

    def line_lead(self, query, corpus):
        """Return (row, key, section, score, lead, spread) for the best line of a live current note, where lead is
        how far it scores above the best line of any other current note, in standard deviations (spread) of the
        current notes' line scores. None when fewer than two current notes are live."""
        scores = self.line_scores(query, corpus)
        rows = self.current_rows(corpus)
        best = {}
        for idx in sorted(rows, key=lambda i: -scores[i]):
            best.setdefault(self.line_meta[idx][0], idx)
            if len(best) == 2:
                break
        if len(best) < 2:
            return None
        first, second = best.values()
        spread = statistics.pstdev([float(scores[i]) for i in rows])
        lead = (scores[first] - scores[second]) / spread if spread > 0 else 0.0
        key, _, section = self.line_meta[first]
        return first, key, section, float(scores[first]), float(lead), spread

    def search(self, query, corpus, limit, *, per_note=1):
        """Return list of (cosine_sim, key, section) strictly gated on live `corpus.has(key)` and exact `sha256`."""
        np = self._np
        if not len(self.meta):
            return []
        scores = self._scores(query)
        if np is not None:
            order = np.argsort(-scores)
        else:
            order = sorted(range(len(scores)), key=lambda i: -scores[i])

        live = corpus.notes
        results = []
        seen_counts = {}
        seen_sections = set()
        for idx in order:
            key, sha, sec = self.meta[int(idx)]
            if not corpus.has(key) or live[key].sha256 != sha:
                continue
            if per_note is not None and seen_counts.get(key, 0) >= per_note:
                continue
            if (key, sec) in seen_sections:
                continue
            seen_sections.add((key, sec))
            seen_counts[key] = seen_counts.get(key, 0) + 1
            results.append((float(scores[int(idx)]), key, sec))
            if len(results) >= limit:
                break
        return results


def maybe_load_encoder(model_dir=None, *, threads=None):
    """Load an OnnxBiEncoder when explicitly requested or configured via COLDMEMORY_HYBRID_MODEL."""
    if os.environ.get("COLDMEMORY_HYBRID", "").strip().lower() in ("0", "false", "off", "no"):
        return None
    target = model_dir or os.environ.get("COLDMEMORY_HYBRID_MODEL", "").strip()
    if not target:
        return None
    if not available():
        return None
    return OnnxBiEncoder(target, threads=threads)
