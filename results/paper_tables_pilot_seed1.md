# Results — mode: PILOT (public real messages, not the paper's dataset); training: synthetic; seeds: [1]; train sample: 20000

## Main result (%, mean ± sd over seeds)

| System | Synthetic F1 | Real F1 | Gap | Scam recall (real) | False alarms (real) |
| --- | --- | --- | --- | --- | --- |
| Qwen2.5-7B-Instruct (zero_shot) | 75.0 | 78.9 | -3.9 | 94.1 | 30.6 |
| muril (trained_on_synthetic) | 96.9 | 62.7 | 34.2 | 29.7 | 3.1 |
| muril (trained_on_real) | 34.3 | 97.5 | -63.2 | 97.4 | 2.2 |
| tfidf_logreg (trained_on_synthetic) | 97.4 | 53.5 | 43.9 | 54.9 | 45.8 |
| tfidf_logreg (trained_on_real) | 50.1 | 96.8 | -46.6 | 96.6 | 2.8 |
| xlmr (trained_on_synthetic) | 97.8 | 83.1 | 14.7 | 73.7 | 9.0 |
| xlmr (trained_on_real) | 41.5 | 97.6 | -56.1 | 97.8 | 2.2 |

## Real F1 by language

| System | english | hindi | hinglish |
| --- | --- | --- | --- |
| Qwen2.5-7B-Instruct (zero_shot) | 80.0 | 45.9 | 100.0 |
| muril (trained_on_synthetic) | 62.3 | 71.5 | 34.3 |
| muril (trained_on_real) | 97.5 | 87.0 | 93.5 |
| tfidf_logreg (trained_on_synthetic) | 55.0 | 21.1 | 57.6 |
| tfidf_logreg (trained_on_real) | 96.8 | 55.3 | 91.8 |
| xlmr (trained_on_synthetic) | 83.0 | 63.5 | 54.4 |
| xlmr (trained_on_real) | 97.6 | 90.8 | 93.7 |

## Scam recall by type (real)

| System | kyc | loan | lottery | other | parcel | refund |
| --- | --- | --- | --- | --- | --- | --- |
| Qwen2.5-7B-Instruct (zero_shot) | 100.0 | 100.0 | 100.0 | 93.7 | 87.5 | 94.4 |
| muril (trained_on_synthetic) | 22.2 | 38.4 | 66.2 | 28.6 | 33.1 | 31.5 |
| muril (trained_on_real) | 100.0 | 98.4 | 98.3 | 97.0 | 98.7 | 100.0 |
| tfidf_logreg (trained_on_synthetic) | 98.7 | 65.6 | 87.5 | 51.8 | 58.3 | 47.0 |
| tfidf_logreg (trained_on_real) | 100.0 | 99.2 | 97.0 | 96.0 | 99.7 | 99.8 |
| xlmr (trained_on_synthetic) | 94.3 | 88.0 | 93.5 | 70.5 | 87.4 | 86.0 |
| xlmr (trained_on_real) | 99.5 | 99.2 | 100.0 | 97.5 | 98.0 | 100.0 |