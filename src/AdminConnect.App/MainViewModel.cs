using System.Collections.ObjectModel;
using System.Windows;
using AdminConnect.Core;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;

namespace AdminConnect.App;

public partial class MainViewModel(ISessionRepository repository) : ObservableObject
{
    private IReadOnlyList<Session> _all = [];

    public ObservableCollection<Session> Sessions { get; } = [];

    [ObservableProperty] private string _search = "";
    [ObservableProperty] private string _name = "";
    [ObservableProperty] private string _host = "";
    [ObservableProperty] private string _username = "";
    [ObservableProperty] private string _status = "Not connected";

    partial void OnSearchChanged(string value) => Filter();

    public async Task LoadAsync()
    {
        _all = await repository.GetAllAsync();
        Filter();
    }

    private void Filter()
    {
        Sessions.Clear();
        foreach (var s in _all.Where(s => s.Name.Contains(Search, StringComparison.OrdinalIgnoreCase)
                     || s.Host.Contains(Search, StringComparison.OrdinalIgnoreCase)))
            Sessions.Add(s);
    }

    [RelayCommand]
    private async Task AddAsync()
    {
        var session = new Session { Name = Name.Trim(), Host = Host.Trim(), Username = Username.Trim() };
        if (session.Validate() is { } error) { Status = error; return; }
        await repository.AddAsync(session);
        Name = Host = Username = "";
        Status = "Session saved";
        await LoadAsync();
    }

    [RelayCommand]
    private static void ToggleTheme()
    {
        var app = Application.Current;
        app.ThemeMode = app.ThemeMode == ThemeMode.Dark ? ThemeMode.Light : ThemeMode.Dark;
    }
}
