using System.Globalization;
using System.Threading;
using System.Windows;
using System.Windows.Threading;
using AppProxy.Core.Services;
using AppProxy.UI.Services;
using Wpf.Ui.Appearance;
using Wpf.Ui.Markup;

namespace AppProxy.Tests;

internal static class WpfTestHost
{
    private static readonly Lazy<Task<Dispatcher>> HostDispatcher = new(StartDispatcher);

    public static async Task RunAsync(Action action)
    {
        var dispatcher = await HostDispatcher.Value.ConfigureAwait(false);
        await dispatcher.InvokeAsync(action).Task.ConfigureAwait(false);
    }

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
