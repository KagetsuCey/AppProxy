using System.IO;
using System.Windows;
using System.Windows.Threading;
using AppProxy.Core.Services;
using AppProxy.UI.Services;
using AppProxy.UI.ViewModels;
using AppProxy.UI.Views;
using Wpf.Ui.Appearance;

namespace AppProxy.UI;

public partial class App : Application
{
    public static MainViewModel ViewModel { get; private set; } = null!;

    private SingleInstanceGuard? _singleInstanceGuard;
    private int _fatalReported;
    private bool _isExiting;

    protected override void OnStartup(StartupEventArgs e)
    {
        DispatcherUnhandledException += OnDispatcherUnhandledException;
        AppDomain.CurrentDomain.UnhandledException += OnDomainUnhandledException;

        try
        {
            base.OnStartup(e);

            _singleInstanceGuard = new SingleInstanceGuard();
            if (!_singleInstanceGuard.IsPrimaryInstance)
            {
                _singleInstanceGuard.SignalPrimaryInstance();
                _singleInstanceGuard.Dispose();
                _singleInstanceGuard = null;
                Shutdown(0);
                return;
            }

            ViewModel = new MainViewModel();
            ApplyThemeSafe(ViewModel.IsDarkTheme);
            ThemeTokenHelper.ApplySemanticTokens(ViewModel.IsDarkTheme);

            var mainWindow = new MainWindow();
            MainWindow = mainWindow;
            _singleInstanceGuard.ActivationRequested += () =>
            {
                try
                {
                    Dispatcher.BeginInvoke(() =>
                    {
                        try
                        {
                            if (!_isExiting)
                            {
                                mainWindow.BringToForeground();
                            }
                        }
                        catch
                        {
                        }
                    });
                }
                catch
                {
                }
            };
            bool startMinimized = e.Args.Any(a =>
                string.Equals(a, AutoStartService.MinimizedArg, StringComparison.OrdinalIgnoreCase) ||
                string.Equals(a, "/minimized", StringComparison.OrdinalIgnoreCase));
            if (startMinimized)
            {
                mainWindow.StartMinimizedToTray();
            }
            else
            {
                mainWindow.Show();
            }
        }
        catch (Exception ex)
        {
            ReportFatalException(AppLocalization.T("AppProxy 启动初始化失败", "AppProxy failed to initialize"), ex);
            Shutdown(1);
        }
    }

    protected override void OnExit(ExitEventArgs e)
    {
        _isExiting = true;
        DispatcherUnhandledException -= OnDispatcherUnhandledException;
        AppDomain.CurrentDomain.UnhandledException -= OnDomainUnhandledException;
        _singleInstanceGuard?.Dispose();
        _singleInstanceGuard = null;
        ViewModel?.Dispose();
        base.OnExit(e);
    }

    private static void ApplyThemeSafe(bool isDark)
    {
        var theme = isDark ? ApplicationTheme.Dark : ApplicationTheme.Light;
        try
        {
            ApplicationThemeManager.Apply(theme, Wpf.Ui.Controls.WindowBackdropType.Mica, updateAccent: false);
        }
        catch
        {
            try
            {
                ApplicationThemeManager.Apply(theme, Wpf.Ui.Controls.WindowBackdropType.None, updateAccent: false);
            }
            catch
            {
            }
        }
    }

    private void OnDispatcherUnhandledException(object sender, DispatcherUnhandledExceptionEventArgs e)
    {
        bool hasVisibleWindow = false;
        try
        {
            foreach (Window w in Windows)
            {
                if (w.IsVisible)
                {
                    hasVisibleWindow = true;
                    break;
                }
            }
        }
        catch
        {
        }

        ReportFatalException(
            hasVisibleWindow
                ? AppLocalization.T("AppProxy 运行时发生未处理异常", "Unhandled exception in AppProxy")
                : AppLocalization.T("AppProxy 启动阶段发生未处理异常", "Unhandled startup exception in AppProxy"),
            e.Exception);

        e.Handled = true;
        if (!hasVisibleWindow)
        {
            Shutdown(1);
        }
    }

    private void OnDomainUnhandledException(object sender, UnhandledExceptionEventArgs e)
    {
        if (e.ExceptionObject is Exception ex)
        {
            ReportFatalException(AppLocalization.T("AppProxy 发生致命异常", "Fatal exception in AppProxy"), ex);
        }
    }

    private void ReportFatalException(string title, Exception ex)
    {
        string? logPath = TryWriteCrashLog(ex);
        if (Interlocked.Exchange(ref _fatalReported, 1) != 0)
        {
            return;
        }

        string details = logPath is not null
            ? AppLocalization.T(
                $"{title}：\n\n{ex.GetType().Name}: {ex.Message}\n\n完整错误日志已写入：\n{logPath}",
                $"{title}:\n\n{ex.GetType().Name}: {ex.Message}\n\nFull error log written to:\n{logPath}")
            : $"{title}:\n\n{ex}";

        try
        {
            System.Windows.MessageBox.Show(details, AppLocalization.T("AppProxy 错误", "AppProxy Error"), MessageBoxButton.OK, MessageBoxImage.Error);
        }
        catch
        {
        }
    }

    private static string? TryWriteCrashLog(Exception ex)
    {
        string content = $"[{DateTimeOffset.Now:O}] Unhandled Exception{Environment.NewLine}{ex}{Environment.NewLine}{new string('-', 60)}{Environment.NewLine}";
        string path = AppPaths.GetCrashLogFilePath(AppPaths.UiCrashLogFileName);
        try
        {
            string? dir = Path.GetDirectoryName(path);
            if (!string.IsNullOrEmpty(dir))
            {
                Directory.CreateDirectory(dir);
            }
            File.AppendAllText(path, content);
            ConfigService.TryRestrictFileToCurrentUser(path);
            return path;
        }
        catch
        {
            return null;
        }
    }
}
