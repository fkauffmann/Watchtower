# Ouvre le dashboard sur http://127.0.0.1:8501
Set-Location (Split-Path $PSScriptRoot)
& .\.venv\Scripts\python.exe -m streamlit run dashboard\app.py --server.headless false
