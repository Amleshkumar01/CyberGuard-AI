import joblib

model = joblib.load("model/attack_model.pkl")

sample = [[1200, 9000, 6.5, 1]]   # example features
result = model.predict(sample)

print("Prediction:", result)
