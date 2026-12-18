# Synthetic Is Not Real

Code for the paper **"Synthetic Is Not Real: Scam Detectors Trained on Synthetic Data Fail on Real Indian Messages"** by Darsh Italiya and Saswati Chatterjee (Faculty of IT and Computer Science, Parul University).

The study trains Indian scam-message detectors on synthetic (machine-written) messages and tests them on real messages, to measure how much accuracy is lost.

## Quick start (Google Colab)

1. Open `notebooks/scam_synthetic_vs_real_colab.ipynb` in [Google Colab](https://colab.research.google.com) (File → Upload notebook).
2. Runtime → Change runtime type → **T4 GPU**.
3. Run the cells from top to bottom. In pilot mode (`USE_OWN_DATA = False`) the notebook downloads the public data itself; skip Steps 4–6.
4. Step 11 writes `paper_tables.md` with every number used in the paper.

## Data

Both datasets are public and are downloaded by the notebook:

| Dataset | Size | Licence |
| --- | --- | --- |
| [ScamShield dataset](https://huggingface.co/datasets/sidzzz07/scamshield-dataset) | 85,680 messages (English, Hindi, Hinglish; real and synthetic) | MIT |
| [Indian scam SMS, synthetic audited](https://huggingface.co/datasets/Ridham115/indian-scam-sms-synthetic-audited) | 1,580 messages | CC BY 4.0 |

No raw personal data is stored in this repository.

## Repository layout

| Path | Contents |
| --- | --- |
| `notebooks/` | Full pipeline as one Colab notebook (data download, pools, splits, training, evaluation, tables) |
| `scripts/` | The same steps as separate command-line scripts, plus tools to anonymise and label your own collected messages |
| `figures/` | Paper figures and the script that draws them |
| `results/` | Result tables from the reported run (single run, seed 1) |
| `app/` | **Satark**, a research-prototype web app (register, log in, check a message, see reasons and accuracy). See [`app/README.md`](app/README.md) |

## Satark app (prototype)

`app/` holds a working web app that shows how a real-trained detector could warn users: secure accounts (bcrypt passwords, server-side sessions, CSRF protection, rate limits and lockout), an SQLite database, a message checker that explains its warnings, and a screen with the paper's measured accuracy. It has not been tested with users, and by default it runs a demo rule engine rather than the paper's model. Setup and the security design are in [`app/README.md`](app/README.md).

## Detectors

- TF-IDF (character 2–5-grams + word 1–2-grams) with logistic regression
- MuRIL base (`google/muril-base-cased`), fine-tuned
- XLM-R base (`xlm-roberta-base`), fine-tuned
- Qwen2.5-7B-Instruct, zero-shot

## Citation

If you use this code, please cite the paper (details to be added on publication).

## Licence

Code released under the MIT Licence. The datasets keep their own licences.
