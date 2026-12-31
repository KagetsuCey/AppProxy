using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Threading;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Threading;
using AppProxy.Core.Models;
using AppProxy.Core.Services;
using AppProxy.UI.Services;
using AppProxy.UI.ViewModels;
using Wpf.Ui.Appearance;
using Wpf.Ui.Markup;
using Xunit;

namespace AppProxy.Tests;

internal static class WpfTestHost
{
    private static readonly Lazy<Task<Dispatcher>> HostDispatcher = new(StartDispatcher);

    public static async Task RunAsync(Action action)
    {
        var dispatcher = await HostDispatcher.Value.ConfigureAwait(false);
        await dispatcher.InvokeAsync(action).Task.ConfigureAwait(false);
    }

    public static void UpdateLayout(Window window)
    {
        window.UpdateLayout();
        window.Dispatcher.Invoke(() => { }, DispatcherPriority.DataBind);
        window.UpdateLayout();
    }

    public static IEnumerable<DependencyObject> Descendants(DependencyObject parent)
    {
        for (int i = 0; i < VisualTreeHelper.GetChildrenCount(parent); i++)
        {
            DependencyObject child = VisualTreeHelper.GetChild(parent, i);
            yield return child;
            foreach (DependencyObject descendant in Descendants(child))
            {
                yield return descendant;
            }
        }
    }

    public static Window CreateHiddenWindow(
        MainViewModel vm,
        FrameworkElement content,
        double width = 960,
        double height = 800) =>
        new()
        {
            DataContext = vm,
            Content = content,
            Width = width,
            Height = height,
            ShowActivated = false,
            ShowInTaskbar = false,
            Opacity = 0
        };

    public static void WithBindingTraceGuard(Action action)
    {
        TraceSource bindingTrace = PresentationTraceSources.DataBindingSource;
        SourceLevels previousLevel = bindingTrace.Switch.Level;
        using var output = new StringWriter();
        using var listener = new TextWriterTraceListener(output);
        bindingTrace.Switch.Level = SourceLevels.Error;
        bindingTrace.Listeners.Add(listener);
        try
        {
            action();
            listener.Flush();
            Assert.Empty(output.ToString());
        }
        finally
        {
            bindingTrace.Listeners.Remove(listener);
            bindingTrace.Switch.Level = previousLevel;
        }
    }

    public static void WithTempConfig(
        Action<ConfigService> action,
        bool seedEmptyConfig = false,
        string prefix = "AppProxyTest_")
    {
        DirectoryInfo directory = Directory.CreateTempSubdirectory(prefix);
        try
        {
            var service = new ConfigService(Path.Combine(directory.FullName, "config.json"));
            if (seedEmptyConfig)
            {
                service.Save(new AppConfig());
            }

            action(service);
        }
        finally
        {
            TestProcessHelper.DeleteDirSafe(directory.FullName);
        }
    }

    public static Task WithViewModelAsync(
        Action<MainViewModel, ConfigService> action,
        bool startBridgeDiscovery = false,
        bool seedEmptyConfig = false,
        string prefix = "AppProxyTest_") =>
        RunAsync(() => WithTempConfig(service =>
        {
            using var vm = new MainViewModel(service, startBridgeDiscovery: startBridgeDiscovery);
            action(vm, service);
        }, seedEmptyConfig: seedEmptyConfig, prefix: prefix));

    public static Task RenderPageAsync<T>(
        Func<T> createView,
        Action<MainViewModel, T, Window> verify,
        double width = 960,
        double height = 800,
        string prefix = "AppProxyPageTest_")
        where T : UserControl =>
        WithViewModelAsync((vm, _) => WithBindingTraceGuard(() =>
        {
            T view = createView();
            Window window = CreateHiddenWindow(vm, view, width, height);
            try
            {
                window.Show();
                UpdateLayout(window);
                verify(vm, view, window);
            }
            finally
            {
                window.Close();
            }
        }), startBridgeDiscovery: false, seedEmptyConfig: true, prefix: prefix);

    private static Task<Dispatcher> StartDispatcher()
    {
        var ready = new TaskCompletionSource<Dispatcher>(TaskCreationOptions.RunContinuationsAsynchronously);
        var thread = new Thread(() =>
        {
            try
            {
                var dispatcher = Dispatcher.CurrentDispatcher;
                var app = Application.Current ?? new Application
                {
                    ShutdownMode = ShutdownMode.OnExplicitShutdown
                };

                var dictionaries = app.Resources.MergedDictionaries;
                dictionaries.Add(new ThemesDictionary { Theme = ApplicationTheme.Dark });
                dictionaries.Add(new ControlsDictionary());
                dictionaries.Add(new ResourceDictionary
                {
                    Source = new Uri("pack://application:,,,/AppProxy.UI;component/Themes/AppStyles.xaml")
                });
                AppLocalization.TestCultureOverride = new CultureInfo("zh-CN");
                UiLocalizationManager.ApplyLanguage(AppLocalization.LanguageZhCn);
                ThemeTokenHelper.ApplySemanticTokens(isDark: true);

                ready.SetResult(dispatcher);
            }
            catch (Exception exception)
            {
                ready.SetException(exception);
                return;
            }

            Dispatcher.Run();
        })
        {
            IsBackground = true
        };
        thread.SetApartmentState(ApartmentState.STA);
        thread.Start();
        return ready.Task;
    }
}
