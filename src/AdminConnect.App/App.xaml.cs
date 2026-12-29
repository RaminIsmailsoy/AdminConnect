using System.IO;
using System.Windows;
using AdminConnect.Core;
using AdminConnect.Infrastructure;
using AdminConnect.Storage;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Serilog;

namespace AdminConnect.App;

public partial class App : Application
{
    private ServiceProvider? _services;

    protected override async void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);
        try
        {
            var paths = AppPaths.Resolve(AppContext.BaseDirectory,
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData));
            Directory.CreateDirectory(paths.Logs);
            Log.Logger = new LoggerConfiguration()
                .WriteTo.File(Path.Combine(paths.Logs, "app-.log"),
                    rollingInterval: RollingInterval.Day, retainedFileCountLimit: 7)
                .CreateLogger();

            _services = new ServiceCollection()
                .AddLogging(b => b.AddSerilog(dispose: true))
                .AddDbContextFactory<AppDbContext>(o => o.UseSqlite($"Data Source={paths.Database}"))
                .AddSingleton<ISessionRepository, SessionRepository>()
                .AddSingleton<IKnownHostsRepository, KnownHostsRepository>()
                .AddSingleton<MainViewModel>()
                .AddSingleton<MainWindow>()
                .BuildServiceProvider();

            var factory = _services.GetRequiredService<IDbContextFactory<AppDbContext>>();
            await using (var db = await factory.CreateDbContextAsync())
                await db.Database.MigrateAsync();

            await _services.GetRequiredService<MainViewModel>().LoadAsync();
            _services.GetRequiredService<MainWindow>().Show();
        }
        catch (Exception ex)
        {
            Log.Fatal(ex, "Startup failed");
            MessageBox.Show("AdminConnect could not start. See the log for details.", "AdminConnect");
            Shutdown(1);
        }
    }

    protected override void OnExit(ExitEventArgs e)
    {
        _services?.Dispose();
        base.OnExit(e);
    }
}

