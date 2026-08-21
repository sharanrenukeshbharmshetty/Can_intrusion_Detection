import os
import pandas as pd
from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import classification_report, accuracy_score
import joblib

# Paths
BASE_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__)))
ARCHIVE_DIR = os.path.join(BASE_DIR, 'archive')

# Load datasets
csv_files = [f for f in os.listdir(ARCHIVE_DIR) if f.endswith('.csv')]

dfs = []
for file in csv_files:
    path = os.path.join(ARCHIVE_DIR, file)
    df = pd.read_csv(path)
    dfs.append(df)

# Concatenate all data
data = pd.concat(dfs, ignore_index=True)

# Assume the label column is named 'label'
if 'label' not in data.columns:
    raise ValueError('Expected a column named "label" in the datasets')

X = data.drop(columns=['label'])
y = data['label']

# Simple preprocessing: fill NaNs
X = X.fillna(0)

# Train/test split
X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=42)

# Train a RandomForest model
clf = RandomForestClassifier(n_estimators=200, random_state=42, n_jobs=-1)
clf.fit(X_train, y_train)

# Evaluation
y_pred = clf.predict(X_test)
print('Accuracy:', accuracy_score(y_test, y_pred))
print('Classification Report:\n', classification_report(y_test, y_pred))

# Save the model
model_path = os.path.join(BASE_DIR, 'ids_model.pkl')
joblib.dump(clf, model_path)
print(f'Model saved to {model_path}')
