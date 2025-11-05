# ml/serve.py
import string
import joblib
import numpy as np

# NLTK: match training-time preprocessing (stopwords + Porter stemmer)
import nltk
nltk.download("stopwords", quiet=True)
from nltk.corpus import stopwords
from nltk.stem.porter import PorterStemmer

_stop = set(stopwords.words("english"))
_stemmer = PorterStemmer()

def _clean_text(text: str) -> str:
    t = text.lower().translate(str.maketrans("", "", string.punctuation)).split()
    t = [_stemmer.stem(w) for w in t if w not in _stop]
    return " ".join(t)

class SpamModel:
    def __init__(self, model_path="ml/model.joblib", vec_path="ml/vectorizer.joblib"):
        # Load your trained artifacts (exported from export_model.py)
        self.model = joblib.load(model_path)
        self.vectorizer = joblib.load(vec_path)

    def predict_proba(self, texts):
        """Return probability of spam for each input text."""
        cleaned = [_clean_text(x) for x in texts]
        X = self.vectorizer.transform(cleaned)
        proba = self.model.predict_proba(X)  # classes assumed [0, 1] = [ham, spam]
        return proba[:, 1].tolist()

    def predict_label(self, texts, threshold=0.5):
        """Return 1 if spam probability >= threshold, else 0."""
        p = np.array(self.predict_proba(texts))
        return (p >= threshold).astype(int).tolist()
