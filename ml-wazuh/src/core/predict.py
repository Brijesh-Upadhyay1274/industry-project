import os
import pickle
import pandas as pd
import shap
from .features import extract_features

class AnomalyDetector:
    def __init__(self, model_dir="models"):
        self.model_path = os.path.join(model_dir, "isolation_forest.pkl")
        self.encoder_path = os.path.join(model_dir, "categorical_encoder.pkl")
        self.model = None
        self.encoder = None
        self.explainer = None
        self.feature_names = ["hour_of_day", "day_of_week", "rule_level", "rule_id", "srcip", "user"]
        self.categorical_cols = ["rule_id", "srcip", "user"]
        
        self.load_models()
        self.init_explainer()
        
    def load_models(self):
        if not os.path.exists(self.model_path) or not os.path.exists(self.encoder_path):
            raise FileNotFoundError("Model files not found. Please train the model first.")
            
        with open(self.model_path, "rb") as f:
            self.model = pickle.load(f)
            
        with open(self.encoder_path, "rb") as f:
            self.encoder = pickle.load(f)
            
    def init_explainer(self):
        # We use a TreeExplainer since IsolationForest is a tree-based model
        # SHAP might require a background dataset, but TreeExplainer on IsolationForest doesn't strictly need one
        try:
            self.explainer = shap.TreeExplainer(self.model)
        except Exception as e:
            print(f"Warning: Could not initialize SHAP explainer: {str(e)}")
            self.explainer = None
            
    def predict(self, alert_dict):
        """
        Receives a raw alert dictionary, extracts features, runs inference, and explains nicely.
        """
        # 1. Feature Extraction
        features = extract_features(alert_dict)
        df = pd.DataFrame([features])
        
        # 2. Encoding
        # Make a copy since we need the encoded one for the model, but might want the raw one for info
        df_encoded = df.copy()
        
        # In OrdinalEncoder, order matters! ensure same columns order as training
        try:
            df_encoded[self.categorical_cols] = self.encoder.transform(df[self.categorical_cols])
        except Exception:
            # Fallback if categories are messy
            pass 
        
        # Ensure correct column order
        X = df_encoded[self.feature_names]
        
        # 3. Model Inference
        # decision_function gives anomaly score (lower is more anomalous, < 0 usually is anomaly)
        score = float(self.model.decision_function(X)[0])
        is_anomaly = float(self.model.predict(X)[0]) == -1
        
        result = {
            "is_anomaly": is_anomaly,
            "anomaly_score": round(score, 4),
            "features": features,
            "explanation": []
        }
        
        # 4. Generate SHAP Explanation if it's anomalous
        if is_anomaly and self.explainer:
            try:
                shap_values = self.explainer.shap_values(X)
                # For Isolation Forest, SHAP values dimensions vary by version. Usually it's a 1D array per sample
                if len(shap_values.shape) == 3:
                    contributions = shap_values[0, :, 0]
                else:
                    contributions = shap_values[0]
                    
                # Pair features with their importance score
                feature_importance = [(feat, val) for feat, val in zip(self.feature_names, contributions)]
                # Sort by absolute contribution (highest impact first)
                feature_importance.sort(key=lambda x: abs(x[1]), reverse=True)
                
                # Take top 3 contributors
                top_reasons = feature_importance[:3]
                for feat, imp in top_reasons:
                    raw_val = features[feat]
                    direction = "contributed heavily" if imp < 0 else "was unusual"
                    result["explanation"].append(f"Feature '{feat}' (value: {raw_val}) {direction}.")
            except Exception as e:
                result["explanation"].append(f"Could not generate SHAP mapping: {str(e)}")
        elif is_anomaly:
            # Fallback dumb explanation
            result["explanation"].append("High rule_level or unknown contextual values.")
            
        return result
