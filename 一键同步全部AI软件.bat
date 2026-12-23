@echo off
chcp 65001 >nul
setlocal
echo ========================================================================
echo   猛人大师研发工坊 · 全平台多 AI 软件一键同步向导 (v1.7.1)
echo   支持: Antigravity / Claude Code / Codex / Cursor / DeepSeek Harness
echo         Kimi / Trae CN / WorkBuddy AI / GitHub Copilot / 通用 .agents
echo ========================================================================
echo.
where node >nul 2>nul
if errorlevel 1 (
  echo [错误] 未检测到 Node.js！请先安装 Node.js 20 或以上版本：
  echo        https://nodejs.org/
  pause
  exit /b 1
)
echo 正在自动扫描本机已安装的 AI 软件，并通过共享唯一源码安全同步（绝不覆盖原有配置）...
echo.
node "%~dp0scripts\install-universal.mjs" --action install --target auto %*
set "EXIT_CODE=%ERRORLEVEL%"
echo.
if "%EXIT_CODE%"=="0" (
  echo ========================================================================
  echo   [成功] 已同步到本机全部已检测到的 AI 软件，并导出网页版专属指令包！
  echo   查看状态: node scripts\install-universal.mjs --action status
  echo   网页导出: exports\ 目录下（通用版 / DeepSeek 专属版 / Kimi 专属版）
  echo ========================================================================
) else (
  echo ========================================================================
  echo   [失败] 同步过程检测到异常（退出码: %EXIT_CODE%），请查看上方错误信息。
  echo ========================================================================
)
pause
exit /b %EXIT_CODE%
