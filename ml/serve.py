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

#Preprocessing Text
#Lowercase + remove punctuation + split
def _clean_text(text: str) -> str:
    t = text.lower().translate(str.maketrans("", "", string.punctuation)).split()
    # If not in stopword list _stop, apply porter stemming
    t = [_stemmer.stem(w) for w in t if w not in _stop]
    return " ".join(t)

# Loads model.joblib + vectorizer.joblib
class SpamModel:
    def __init__(self, model_path="ml/model.joblib", vec_path="ml/vectorizer.joblib"):
        # Load trained artifacts (exported from export_model.py)
        self.model = joblib.load(model_path)
        self.vectorizer = joblib.load(vec_path)

# New emails are treated like training emails 
# Used for the average spam confidence, spam probability for each email
# manual spam checker, chart metrics 
    def predict_proba(self, texts):
        cleaned = [_clean_text(x) for x in texts]
        # TF-IDF on cleaned text
        X = self.vectorizer.transform(cleaned)
        # [0, 1] = [ham, spam]
        proba = self.model.predict_proba(X)  
        # Returns spam probability
        return proba[:, 1].tolist()
    
# Get spam probability, compare against 0.5 default threshold
#
    def predict_label(self, texts, threshold=0.5):
        # Get spam probabilites
        p = np.array(self.predict_proba(texts))
        # Binary classification
        # Labels used for marking "SPAM" vs "HAM"
        return (p >= threshold).astype(int).tolist()
