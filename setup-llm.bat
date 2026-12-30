@echo off
echo ======================================================
echo   CyberMind - Free Local LLM Setup (NO API KEY NEEDED)
echo ======================================================
echo.
where ollama >nul 2>nul
if errorlevel 1 (
  echo [1/3] Installing Ollama...
  winget install -e --id Ollama.Ollama
  echo.
  echo Ollama installed! Please CLOSE this window, open a NEW Command Prompt,
  echo and run setup-llm.bat again to download your free ChatGPT-like model.
  pause
  exit /b 0
)

echo [1/2] Downloading local LLM model (qwen3:4b ~2.5 GB)...
ollama pull qwen3:4b
if errorlevel 1 (
  echo Failed to pull model. Make sure Ollama is running and you have internet.
  pause
  exit /b 1
)

echo.
echo [2/2] Creating custom "cybertrace-ai" model from Modelfile...
ollama create cybertrace-ai -f "%~dp0Modelfile"
echo.
echo DONE! Restart CyberMind (run.py) or click the orange pill in the Assistant
echo header to switch to "cybertrace-ai". Enjoy your free private local LLM!
pause
