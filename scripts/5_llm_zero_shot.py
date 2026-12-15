"""
Step 4b: zero-shot open LLM baseline (no training). Needs a GPU (Colab T4 is fine).

    python 5_llm_zero_shot.py --real real_messages.csv --synthetic synthetic_messages.csv \
        --model Qwen/Qwen2.5-7B-Instruct

Try 2-3 models (e.g. Qwen2.5-7B-Instruct, Llama-3.1-8B-Instruct, gemma-2-9b-it).
Uses the same 30% test splits as the other scripts (seed 1 by default) so results line up.
"""
import argparse
import json

import pandas as pd
import torch
from sklearn.model_selection import train_test_split
from transformers import AutoModelForCausalLM, AutoTokenizer

from common_metrics import breakdown, metrics

PROMPT = (
    "You check SMS and WhatsApp messages sent to people in India. "
    "Messages may be in English, Hindi, or Hindi written in English letters (Hinglish). "
    "Personal details are replaced by tags like <PHONE> or <URL>.\n\n"
    "Message: \"{text}\"\n\n"
    "Is this message a scam or genuine? Answer with exactly one word: scam or genuine."
)


@torch.no_grad()
def classify(texts, tok, model, batch=8):
    preds = []
    for i in range(0, len(texts), batch):
        chats = [tok.apply_chat_template([{"role": "user", "content": PROMPT.format(text=t)}],
                                         tokenize=False, add_generation_prompt=True)
                 for t in texts[i:i + batch]]
        enc = tok(chats, return_tensors="pt", padding=True).to(model.device)
        out = model.generate(**enc, max_new_tokens=4, do_sample=False)
        for o in out[:, enc["input_ids"].shape[1]:]:
            ans = tok.decode(o, skip_special_tokens=True).strip().lower()
            preds.append(1 if ans.startswith("scam") else 0)
    return preds


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--real", required=True)
    p.add_argument("--synthetic", required=True)
    p.add_argument("--model", default="Qwen/Qwen2.5-7B-Instruct")
    p.add_argument("--seed", type=int, default=1)
    p.add_argument("--out", default=None)
    a = p.parse_args()

    real = pd.read_csv(a.real).dropna(subset=["text", "label"])
    synth = pd.read_csv(a.synthetic).dropna(subset=["text", "label"])
    strat = real["label"].astype(str) + "_" + real["language"].astype(str)
    _, r_te = train_test_split(real, test_size=0.3, random_state=a.seed, stratify=strat)
    _, s_te = train_test_split(synth, test_size=0.3, random_state=a.seed, stratify=synth["label"])
    r_te, s_te = r_te.reset_index(drop=True), s_te.reset_index(drop=True)

    tok = AutoTokenizer.from_pretrained(a.model, padding_side="left")
    if tok.pad_token is None:
        tok.pad_token = tok.eos_token
    model = AutoModelForCausalLM.from_pretrained(a.model, torch_dtype=torch.float16, device_map="auto")

    pr = classify(r_te["text"].tolist(), tok, model)
    ps = classify(s_te["text"].tolist(), tok, model)
    res = {"model": a.model, "seed": a.seed, "setting": "zero_shot",
           "real_test": metrics(r_te["label"], pr), "synthetic_test": metrics(s_te["label"], ps),
           "real_by_language": breakdown(r_te, pr, "language"),
           "real_by_scam_type": breakdown(r_te, pr, "scam_type")}
    res["gap_macro_f1"] = round(res["synthetic_test"]["macro_f1"] - res["real_test"]["macro_f1"], 4)
    out = a.out or f"results_llm_{a.model.split('/')[-1]}.json"
    json.dump(res, open(out, "w"), indent=2, ensure_ascii=False)
    print(json.dumps({k: res[k] for k in ["model", "real_test", "synthetic_test", "gap_macro_f1"]}))
    print(f"Saved to {out}")


if __name__ == "__main__":
    main()
