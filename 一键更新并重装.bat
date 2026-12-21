@echo off
chcp 65001 >nul
setlocal
echo ========================================================================
echo   土豆姐 AI 大师研发体系 · 从 GitHub 一键拉取更新并重装
echo ========================================================================
echo.
where git >nul 2>nul
if errorlevel 1 (
  echo [错误] 未检测到 Git！请先安装 Git：https://git-scm.com/
  pause
  exit /b 1
)
where node >nul 2>nul
if errorlevel 1 (
  echo [错误] 未检测到 Node.js 20+！请先安装：https://nodejs.org/
  pause
  exit /b 1
)
node "%~dp0scripts\update.mjs" --with-recommended-rules --yes %*
set "EXIT_CODE=%ERRORLEVEL%"
echo.
if "%EXIT_CODE%"=="0" (
  echo [成功] 已拉取最新版并完成重装自检！彻底重启 Antigravity 后生效。
) else (
  echo [失败] 更新或自检未通过（退出码: %EXIT_CODE%），原环境已受保护或自动回滚。
)
pause
exit /b %EXIT_CODE%
