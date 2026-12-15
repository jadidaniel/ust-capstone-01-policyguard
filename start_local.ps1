# Start both FastAPI backend (port 8000) and Streamlit HITL UI (port 8501) locally
$ErrorActionPreference = "Stop"

Write-Host "Starting FastAPI backend on http://127.0.0.1:8000 ..."
$apiProc = Start-Process -FilePath "python" -ArgumentList "-m", "uvicorn", "app.main:app", "--host", "127.0.0.1", "--port", "8000" -PassThru -WindowStyle Minimized

Start-Sleep -Seconds 3

Write-Host "Starting Streamlit Clinician HITL UI on http://127.0.0.1:8501 ..."
$uiProc = Start-Process -FilePath "python" -ArgumentList "-m", "streamlit", "run", "ui/streamlit_app.py", "--server.port", "8501", "--server.address", "127.0.0.1", "--server.headless", "true" -PassThru -WindowStyle Minimized

Write-Host "FastAPI PID: $($apiProc.Id) | Docs: http://127.0.0.1:8000/docs"
Write-Host "Streamlit PID: $($uiProc.Id) | UI: http://127.0.0.1:8501"
