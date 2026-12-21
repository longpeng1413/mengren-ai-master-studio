@echo off
chcp 65001 >nul
setlocal
echo ========================================================================
echo   土豆姐 AI 大师研发体系 · 安全回滚 / 卸载向导
echo ========================================================================
echo.
where node >nul 2>nul
if errorlevel 1 (
  echo [错误] 未检测到 Node.js，请先安装 Node.js 20+。
  pause
  exit /b 1
)
echo 请选择操作模式：
echo   [1] 恢复到安装前的原始备份（推荐，完整还原旧环境）
echo   [2] 干净卸载本套件（保留您原有的其他插件、其他 hooks 与既有 GEMINI.md）
echo   [0] 取消退出
echo.
set /p "CHOICE=请输入数字并回车 [1/2/0]: "
if "%CHOICE%"=="1" (
  node "%~dp0scripts\uninstall.mjs" --restore-backup %*
) else if "%CHOICE%"=="2" (
  node "%~dp0scripts\uninstall.mjs" %*
) else (
  echo 已取消。
  pause
  exit /b 0
)
set "EXIT_CODE=%ERRORLEVEL%"
echo.
if "%EXIT_CODE%"=="0" (
  echo [完成] 已安全恢复/卸载。重启 Antigravity 客户端后生效。
) else (
  echo [失败] 操作未能完成（退出码: %EXIT_CODE%），请检查上方报错。
)
pause
exit /b %EXIT_CODE%
