# Trained Models Directory

Stores serialized ML artifacts (`.joblib`, `.pkl`, `.pt`) and their evaluation metadata JSON files (ignored by Git).
Each saved model must be accompanied by a metadata file recording:
- dataset name & source
- feature column list
- train/test split strategy
- measured accuracy, precision, recall, F1, false-positive rate, ROC-AUC, and confusion matrix
