namespace AdminConnect.Infrastructure;

/// <summary>A "portable.flag" file beside the executable keeps data in that folder.</summary>
public sealed record AppPaths(string Data, bool IsPortable)
{
    public string Database => Path.Combine(Data, "adminconnect.db");
    public string Logs => Path.Combine(Data, "logs");

    public static AppPaths Resolve(string appDir, string localAppData)
    {
        var portable = File.Exists(Path.Combine(appDir, "portable.flag"));
        var data = portable ? Path.Combine(appDir, "data") : Path.Combine(localAppData, "AdminConnect");
        return new AppPaths(data, portable);
    }
}
