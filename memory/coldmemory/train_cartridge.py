"""Train one memory adapter on a CUDA GPU with the Job 2 recipe. --dry-run needs only the standard library."""

import argparse
import hashlib
import json
import math
import os
import random
import subprocess
import sys
from pathlib import Path

END = "<|im_end|>"
RANK, ALPHA, RATE, ACCUMULATE, MAX_TOKENS, SEED = 32, 64, 1.5e-4, 8, 2560, 11
BUSY_MIB = 3072
TARGETS = (".self_attn.q_proj", ".self_attn.k_proj", ".self_attn.v_proj", ".self_attn.o_proj",
           ".mlp.gate_proj", ".mlp.up_proj", ".mlp.down_proj", ".linear_attn.out_proj")


def sha256_file(path):
    with open(path, "rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def preflight(data, model_dir):
    manifest = json.loads((data / "memory.json").read_text(encoding="utf-8"))
    rows = []
    for name in ("train.jsonl", "val.jsonl"):
        if sha256_file(data / name) != manifest["files"][name]:
            raise ValueError(f"{name} does not match memory.json")
        part = [json.loads(line) for line in (data / name).read_text(encoding="utf-8").splitlines()]
        if not part or any(r.keys() != {"id", "group", "prompt", "text"} for r in part):
            raise ValueError(f"{name} is empty or malformed")
        rows.append(part)
    if model_dir.name != manifest["base"]["revision"]:
        raise ValueError("--model-dir must be the pinned Hugging Face snapshot folder")
    return manifest, *rows


def train(train_rows, val_rows, model_dir, adapter_dir, epochs):
    import torch
    import torch.nn.functional as F
    from peft import LoraConfig, get_peft_model
    from transformers import AutoTokenizer, BitsAndBytesConfig, Qwen3_5ForConditionalGeneration

    used = int(subprocess.check_output(
        ["nvidia-smi", "--query-gpu=memory.used", "--format=csv,noheader,nounits"], text=True).split()[0])
    if used > BUSY_MIB:
        raise RuntimeError(f"the GPU is busy ({used} MiB in use)")
    random.seed(SEED)
    torch.manual_seed(SEED)
    tokenizer = AutoTokenizer.from_pretrained(str(model_dir), local_files_only=True)

    def encode(row):
        prompt = tokenizer(row["prompt"], add_special_tokens=False)["input_ids"]
        answer = tokenizer(row["text"] + END, add_special_tokens=False)["input_ids"]
        if len(prompt) + len(answer) > MAX_TOKENS:
            raise ValueError(f"row {row['id']} is longer than {MAX_TOKENS} tokens")
        return prompt + answer, len(prompt)

    examples, checks = list(map(encode, train_rows)), list(map(encode, val_rows))
    model = Qwen3_5ForConditionalGeneration.from_pretrained(
        str(model_dir), local_files_only=True, dtype=torch.bfloat16, device_map={"": 0},
        quantization_config=BitsAndBytesConfig(
            load_in_4bit=True, bnb_4bit_quant_type="nf4", bnb_4bit_use_double_quant=True,
            bnb_4bit_compute_dtype=torch.bfloat16))
    model.config.use_cache = model.config.text_config.use_cache = False
    model.requires_grad_(False)
    targets = sorted(
        name for name, module in model.named_modules()
        if name.startswith("model.language_model.layers.") and name.endswith(TARGETS)
        and (isinstance(module, torch.nn.Linear) or hasattr(module, "quant_state")))
    model = get_peft_model(model, LoraConfig(
        r=RANK, lora_alpha=ALPHA, lora_dropout=0.05, target_modules=targets, bias="none"))
    model.gradient_checkpointing_enable(gradient_checkpointing_kwargs={"use_reentrant": False})
    model.enable_input_require_grads()

    def loss_of(example):
        ids, prompt = example
        batch = torch.tensor([ids], device=model.device)
        with torch.autocast("cuda", dtype=torch.bfloat16):
            logits = model(input_ids=batch, logits_to_keep=len(ids) - prompt + 1).logits
        return F.cross_entropy(logits[0, :-1].float(), batch[0, prompt:])

    def validate():
        model.eval()
        with torch.no_grad():
            value = sum(loss_of(example).item() for example in checks) / len(checks)
        model.train()
        return value

    weights = [p for p in model.parameters() if p.requires_grad]
    optimizer = torch.optim.AdamW(weights, lr=RATE, weight_decay=0.01, betas=(0.9, 0.99))
    per_epoch = math.ceil(len(examples) / ACCUMULATE)
    total = per_epoch * epochs
    warmup = max(1, int(0.06 * total))
    schedule = torch.optim.lr_scheduler.LambdaLR(optimizer, lambda step: min(1.0, (step + 1) / warmup)
                                                 * 0.5 * (1 + math.cos(math.pi * min(1.0, step / total))))
    best = math.inf
    for epoch in range(epochs):
        model.train()
        random.shuffle(examples)
        for start in range(0, len(examples), ACCUMULATE):
            batch = examples[start:start + ACCUMULATE]
            for example in batch:
                (loss_of(example) / len(batch)).backward()
            torch.nn.utils.clip_grad_norm_(weights, 1.0)
            optimizer.step()
            schedule.step()
            optimizer.zero_grad(set_to_none=True)
        score = validate()
        print(f"epoch {epoch + 1}/{epochs}: validation loss {score:.4f}, "
              f"peak {torch.cuda.max_memory_allocated() / 2 ** 30:.2f} GiB", flush=True)
        if score < best:
            best = score
            model.save_pretrained(adapter_dir)
    return best


def export(adapter_dir, model_dir, llama_source, outfile):
    env = os.environ | {"CUDA_VISIBLE_DEVICES": ""}
    env["PYTHONPATH"] = os.pathsep.join(filter(None, [str(llama_source / "gguf-py"), env.get("PYTHONPATH")]))
    subprocess.run([sys.executable, str(llama_source / "convert_lora_to_gguf.py"), str(adapter_dir),
                    "--base", str(model_dir), "--outfile", str(outfile), "--outtype", "f16"], check=True, env=env)
    sys.path.insert(0, str(llama_source / "gguf-py"))
    from gguf import GGUFReader
    return GGUFReader(str(outfile)).fields["general.architecture"].contents()


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("data", "model-dir", "base-gguf", "llama-source", "llama-server", "out"):
        parser.add_argument(f"--{name}", type=Path, required=True)
    parser.add_argument("--epochs", type=int, default=4)
    parser.add_argument("--dry-run", action="store_true", help="check the data and stop before loading a model")
    args = parser.parse_args(argv)
    manifest, train_rows, val_rows = preflight(args.data, args.model_dir)
    print(f"data OK: {len(train_rows)} train rows, {len(val_rows)} validation rows, {args.epochs} epochs", flush=True)
    if args.dry_run:
        return
    args.out.mkdir()
    score = train(train_rows, val_rows, args.model_dir, args.out / "peft", args.epochs)
    adapter = args.out / "adapter.gguf"
    architecture = export(args.out / "peft", args.model_dir, args.llama_source, adapter)
    (args.out / "receipt.json").write_text(json.dumps({
        "train_sha256": manifest["files"]["train.jsonl"], "adapter_sha256": sha256_file(adapter),
        "base_model": manifest["base"], "validation_loss": score,
        "base": {"sha256": sha256_file(args.base_gguf), "runtime_sha256": sha256_file(args.llama_server),
                 "architecture": architecture}}), encoding="utf-8")
    print("trained: adapter.gguf and receipt.json are ready")


if __name__ == "__main__":
    main()
