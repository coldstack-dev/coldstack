"""Local AI-likeness score for a rewrite: the ColdVoice Check ONNX model when installed, else a stdlib heuristic."""

import glob
import json
import math
import os
import re
import statistics
import threading

ONNX, HEURISTIC = "onnx-browser-v2", "heuristic"
THRESHOLDS = {ONNX: 0.50, HEURISTIC: 0.35}
HUB = "~/.cache/huggingface/hub/models--Coldstack--coldvoice-check-browser-v2/snapshots/*"
SLOP = ("delve", "tapestry", "testament to", "important to note", "fast-paced", "ever-evolving", "game-changer",
        "game changer", "unlock the", "unleash", "elevate", "seamless", "leverage", "robust", "cutting-edge",
        "navigate the", "landscape", "in conclusion", "embark", "realm", "harness the", "dive into", "deep dive",
        "furthermore", "moreover", "crucial role", "a myriad of", "at the end of the day")
TEMPLATE = re.compile(r"\bnot (?:just|only|merely)\b[^.!?\n]{0,80}?\b(?:it'?s|it is|but|they'?re)\b"
                      r"|\bwhether you(?:'re| are)\b|\bin today's\b", re.I)
HEADER = re.compile(r"^[ \t]*(?:#{1,6}[ \t]+\S|(?:\d{1,2}[.)][ \t]+)?\*\*[^*\n]+\*\*:?)", re.M)
SENTENCE = re.compile(r"[^.!?]+[.!?]+")

_lock = threading.Lock()
_cache = []


def heuristic(text):
    """Weighted AI tells per 100 words (short texts count as 100), capped at 1.0."""
    lower = text.lower()
    points = 0.2 * sum(lower.count(phrase) for phrase in SLOP) + 0.15 * text.count(chr(0x2014))
    points += 0.3 * len(TEMPLATE.findall(text)) + 0.1 * len(HEADER.findall(text))
    lengths = [len(s.split()) for s in SENTENCE.findall(text)]
    if len(lengths) >= 5 and statistics.pstdev(lengths) < 0.2 * statistics.fmean(lengths):
        points += 0.2
    return min(1.0, points * 100 / max(len(text.split()), 100))


def _open():
    try:
        import numpy
        import onnxruntime
        from tokenizers import Tokenizer
        given = os.environ.get("COLDSTACK_DETECTOR_DIR")
        for root in [given] if given else sorted(glob.glob(os.path.expanduser(HUB))):
            model, vocab = os.path.join(root, "onnx", "model_quantized.onnx"), os.path.join(root, "tokenizer.json")
            if not (os.path.isfile(model) and os.path.isfile(vocab)):
                continue
            tokenizer = Tokenizer.from_file(vocab)
            tokenizer.enable_truncation(max_length=512)
            temperature = 1.0
            calibration = os.path.join(root, "calibration.json")
            if os.path.isfile(calibration):
                with open(calibration, encoding="utf-8") as handle:
                    temperature = float(json.load(handle).get("temperature", 1.0))
                if not (math.isfinite(temperature) and temperature > 0):
                    return None
            session = onnxruntime.InferenceSession(model, providers=["CPUExecutionProvider"])
            return session, tokenizer, temperature, numpy
    except Exception:
        return None
    return None


def _onnx(loaded, text):
    session, tokenizer, temperature, numpy = loaded
    if not (math.isfinite(temperature) and temperature > 0):
        raise ValueError("calibration temperature must be finite and positive")
    encoded = tokenizer.encode(text)
    values = {"input_ids": encoded.ids, "attention_mask": encoded.attention_mask, "token_type_ids": encoded.type_ids}
    feeds = {i.name: numpy.array([values[i.name]], dtype=numpy.int64) for i in session.get_inputs()}
    logits = [float(v) / temperature for v in session.run(None, feeds)[0][0]]
    if not logits or not all(math.isfinite(v) for v in logits):
        raise ValueError("non-finite ONNX logits")
    if len(logits) == 1:
        prob = 1.0 / (1.0 + math.exp(-max(-500.0, min(500.0, logits[0]))))
    else:
        peak = max(logits)
        exps = [math.exp(v - peak) for v in logits]
        prob = exps[1] / sum(exps)
    if not (math.isfinite(prob) and 0.0 <= prob <= 1.0):
        raise ValueError("non-finite ONNX probability")
    return prob


def score_ai(text, scorer=None):
    """Return (ai_prob in [0, 1], backend name). `scorer(text)` replaces both tiers, for tests and callers."""
    if scorer is not None:
        return scorer(text)
    with _lock:
        if not _cache:
            _cache.append(_open())
        loaded = _cache[0]
        if loaded is not None:
            try:
                return _onnx(loaded, text), ONNX
            except Exception:
                _cache[0] = None
    return heuristic(text), HEURISTIC
