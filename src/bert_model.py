import os

import torch
from transformers import AutoTokenizer, AutoModelForSequenceClassification

# Local model folder (used on the development laptop).
_BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LOCAL_MODEL_DIR = os.path.join(_BASE_DIR, "models", "bert_phishing")

# Hugging Face repo (used when the local folder does not exist, e.g. on Streamlit Cloud).
HF_MODEL_ID = "dhiah/cyberphoria-distilbert"

# Use the local folder when it exists, otherwise download from Hugging Face.
MODEL_DIR = LOCAL_MODEL_DIR if os.path.isdir(LOCAL_MODEL_DIR) else HF_MODEL_ID

_tokenizer = None
_model = None


def _load():
    global _tokenizer, _model
    if _model is None:
        _tokenizer = AutoTokenizer.from_pretrained(MODEL_DIR)
        _model = AutoModelForSequenceClassification.from_pretrained(MODEL_DIR)
        _model.eval()


def predict(text: str) -> float:
    """Return the probability (0 to 1) that the text is phishing."""
    _load()
    enc = _tokenizer(text, truncation=True, max_length=128, return_tensors="pt")
    with torch.no_grad():
        logits = _model(**enc).logits
    return torch.softmax(logits, dim=1)[0][1].item()