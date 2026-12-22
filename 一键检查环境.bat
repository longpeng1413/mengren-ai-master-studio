@echo off
chcp 65001 >nul
setlocal
echo ========================================================================
echo   土豆姐 AI 大师研发体系 · 本机环境一键自检
echo ========================================================================
echo.
where node >nul 2>nul
if errorlevel 1 (
  echo [错误] 未检测到 Node.js，请先安装 Node.js 20+：https://nodejs.org/
  pause
  exit /b 1
)
node "%~dp0scripts\verify-install.mjs" %*
set "EXIT_CODE=%ERRORLEVEL%"
echo.
if "%EXIT_CODE%"=="0" (
  echo [通过] 核心插件指纹、物理分权三联铁门、SessionStart 断点钩子与 36 项回归全部正常！
) else (
  echo [未通过] 请查看上方自检报告定位具体缺失项（退出码: %EXIT_CODE%）。
)
pause
exit /b %EXIT_CODE%
