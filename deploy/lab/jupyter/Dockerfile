# Jupyter Notebook started with an empty token and password: anyone who reaches 8888 can run code (jupyter-open).
FROM python:3.12-slim
RUN pip install --no-cache-dir notebook==7.2.2
CMD ["jupyter", "notebook", "--ip=0.0.0.0", "--port=8888", "--no-browser", "--allow-root", "--IdentityProvider.token=", "--ServerApp.password="]
