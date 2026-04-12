import os
import pickle
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import OrdinalEncoder
from sklearn.pipeline import Pipeline
from .features import prepare_dataframe

def train_model(data_path="data/sample_alerts.jsonl", model_dir="models"):
    print(f"Loading data from {data_path}...")
    
    # Check if data exists
    if not os.path.exists(data_path):
        print(f"Error: Data file {data_path} not found. Run dummy_data.py first.")
        return

    df = prepare_dataframe(data_path)
    
    if df.empty:
        print("Error: No data found in the file.")
        return
        
    print(f"Data shape: {df.shape}")
    
    # We have both numerical and categorical features
    # numerical: hour_of_day, day_of_week, rule_level
    # categorical: rule_id, srcip, user
    
    categorical_cols = ["rule_id", "srcip", "user"]
    numerical_cols = ["hour_of_day", "day_of_week", "rule_level"]
    
    print("Encoding categorical features...")
    
    # Prepare ordinal encoder for categoricals with handling for unseen data in production
    encoder = OrdinalEncoder(handle_unknown='use_encoded_value', unknown_value=-1)
    
    df_encoded = df.copy()
    df_encoded[categorical_cols] = encoder.fit_transform(df[categorical_cols])
    
    # Define features to use
    features = [*numerical_cols, *categorical_cols]
    
    print("Training Isolation Forest...")
    # Isolation factor: default contamination is 'auto'
    iso_forest = IsolationForest(
        n_estimators=100, 
        contamination=0.05,  # 5% expected anomaly rate
        random_state=42
    )
    
    # Fit the model
    iso_forest.fit(df_encoded[features])
    
    # Save the encoder and model
    os.makedirs(model_dir, exist_ok=True)
    
    model_path = os.path.join(model_dir, "isolation_forest.pkl")
    encoder_path = os.path.join(model_dir, "categorical_encoder.pkl")
    
    with open(model_path, "wb") as f:
        pickle.dump(iso_forest, f)
        
    with open(encoder_path, "wb") as f:
        pickle.dump(encoder, f)
        
    print(f"Model saved to {model_path}")
    print(f"Encoder saved to {encoder_path}")
    
    # Evaluate on the training set
    df['scores'] = iso_forest.decision_function(df_encoded[features])
    df['anomaly'] = iso_forest.predict(df_encoded[features])
    
    num_anomalies = len(df[df['anomaly'] == -1])
    print(f"Detection on training set: {num_anomalies}/{len(df)} anomalies detected.")

if __name__ == "__main__":
    train_model(
        data_path=os.path.join(os.path.dirname(__file__), "..", "..", "data", "sample_alerts.jsonl"),
        model_dir=os.path.join(os.path.dirname(__file__), "..", "..", "models")
    )
