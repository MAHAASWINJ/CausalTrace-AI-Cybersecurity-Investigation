# ml-models

Trained Isolation Forest artifacts (`<name>-<version>.joblib`) are written here by the anomaly service
(`MODEL_DIR`). They are not committed (see `.gitignore`). Each artifact's SHA-256 is stored in the
`model_versions` table and verified before the file is loaded; artifacts from other sources are never loaded.
