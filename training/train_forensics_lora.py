"""Real QLoRA fine-tuning script for CyberMind's Digital Forensics Assistant.

Runs locally on your NVIDIA GeForce RTX 2050 (4 GB VRAM) using Unsloth + the
already-cached `unsloth/Qwen3-1.7B-unsloth-bnb-4bit` model!
Saves:
- LoRA adapter -> training/cybertrace_lora/
- Sample before/after inference verification
"""
from __future__ import annotations

import json
import os
import time
from pathlib import Path

os.environ["TOKENIZERS_PARALLELISM"] = "false"
os.environ["HF_HUB_OFFLINE"] = "1"  # Use cached local weights — zero extra download!

from datasets import Dataset
from unsloth import FastLanguageModel
from trl import SFTConfig, SFTTrainer

MODEL_NAME = "unsloth/Qwen3-1.7B-unsloth-bnb-4bit"
TRAINING_DIR = Path(__file__).resolve().parent
DATASET_PATH = TRAINING_DIR / "forensics_dataset.jsonl"
OUTPUT_ADAPTER = TRAINING_DIR / "cybertrace_lora"
CHECKPOINT_DIR = TRAINING_DIR / "checkpoints"


def load_formatted_dataset(tokenizer) -> Dataset:
    texts: list[str] = []
    with DATASET_PATH.open("r", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            row = json.loads(line)
            rendered = tokenizer.apply_chat_template(
                row["messages"],
                tokenize=False,
                add_generation_prompt=False,
                enable_thinking=False,
            )
            texts.append(rendered)
    print(f"Loaded {len(texts)} formatted forensics examples.")
    return Dataset.from_dict({"text": texts})


def main() -> None:
    t0 = time.time()
    print(f"Loading cached model: {MODEL_NAME}")
    model, tokenizer = FastLanguageModel.from_pretrained(
        model_name=MODEL_NAME,
        max_seq_length=1024,
        load_in_4bit=True,
        local_files_only=True,
    )

    model = FastLanguageModel.get_peft_model(
        model,
        r=16,
        target_modules=["q_proj", "k_proj", "v_proj", "o_proj", "gate_proj", "up_proj", "down_proj"],
        lora_alpha=16,
        lora_dropout=0,
        bias="none",
        use_gradient_checkpointing="unsloth",
        random_state=42,
    )

    dataset = load_formatted_dataset(tokenizer)

    trainer = SFTTrainer(
        model=model,
        tokenizer=tokenizer,
        train_dataset=dataset,
        args=SFTConfig(
            dataset_text_field="text",
            max_length=1024,
            per_device_train_batch_size=1,
            gradient_accumulation_steps=4,
            warmup_steps=5,
            max_steps=60,
            learning_rate=2e-4,
            logging_steps=10,
            optim="adamw_8bit",
            weight_decay=0.01,
            lr_scheduler_type="linear",
            seed=42,
            output_dir=str(CHECKPOINT_DIR),
            report_to="none",
            packing=False,
        ),
    )

    print("Starting real QLoRA fine-tuning on RTX 2050...")
    stats = trainer.train()
    print(f"Training complete in {time.time() - t0:.1f}s | final train_loss={stats.training_loss:.4f}")

    OUTPUT_ADAPTER.mkdir(parents=True, exist_ok=True)
    model.save_pretrained(str(OUTPUT_ADAPTER))
    tokenizer.save_pretrained(str(OUTPUT_ADAPTER))
    print(f"Saved fine-tuned LoRA adapter -> {OUTPUT_ADAPTER}")

    # Quick live inference verification using the freshly trained forensics adapter!
    FastLanguageModel.for_inference(model)
    test_msgs = [
        {
            "role": "system",
            "content": (
                "You are CyberTrace AI, a warm, precise, evidence-grounded digital forensics assistant inside CyberMind. "
                "Answer strictly from the provided log evidence, cite exact [file:line] references, flag clock skew or missing records, "
                "reassure users on harmless noise, and never invent IPs, users, files, or events."
            ),
        },
        {
            "role": "user",
            "content": (
                "Evidence:\n"
                "[windows_system.txt:19] Critical 29-12-2026 14:28:20 Microsoft-Windows-Eventlog 1102 \"Audit log cleared by user kaushik ip=198.51.100.77\"\n"
                "[process.log:33] WARN seq=500\n[process.log:34] WARN seq=512\n"
                "Question: What happened and what should I do next?"
            ),
        },
    ]
    prompt = tokenizer.apply_chat_template(
        test_msgs, tokenize=False, add_generation_prompt=True, enable_thinking=False
    )
    inputs = tokenizer(prompt, return_tensors="pt").to("cuda")
    outputs = model.generate(**inputs, max_new_tokens=220, temperature=0.2, do_sample=True)
    reply = tokenizer.decode(outputs[0][inputs["input_ids"].shape[1]:], skip_special_tokens=True).strip()
    print("\n=== POST-TRAINING TEST RESPONSE ===")
    print(reply)


if __name__ == "__main__":
    main()
