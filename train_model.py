import csv
import joblib

from pathlib import Path
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import accuracy_score, classification_report

BASE_DIR = Path(__file__).resolve().parent
DATASET_PATH = BASE_DIR / "urls.csv"
MODEL_PATH = BASE_DIR / "phishing_model.pkl"

urls = []
labels = []

with open(DATASET_PATH, "r", encoding="utf-8") as file:
    reader = csv.DictReader(file)

    for row in reader:
        urls.append(row["url"])
        labels.append(int(row["label"]))

X_train, X_test, y_train, y_test = train_test_split(
    urls, labels, test_size=0.30, random_state=42, stratify=labels
)

model = Pipeline([
    ("vectorizer", TfidfVectorizer(analyzer="char", ngram_range=(2, 5))),
    ("classifier", RandomForestClassifier(
        n_estimators=100, random_state=42, class_weight="balanced"
    ))
])

model.fit(X_train, y_train)

predictions = model.predict(X_test)

print("Model: Random Forest")
print("Dataset Records:", len(urls))
print("Accuracy:", accuracy_score(y_test, predictions) * 100)
print(classification_report(y_test, predictions))

joblib.dump(model, MODEL_PATH)

print("Model saved successfully!")
print("Model location:", MODEL_PATH)