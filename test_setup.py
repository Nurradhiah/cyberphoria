import torch, transformers, streamlit, pandas, sqlalchemy
print("Torch:", torch.__version__)
print("GPU available:", torch.cuda.is_available())
print("Transformers:", transformers.__version__)
print("All good!")