using System;
using System.Diagnostics;
using System.IO;
using System.Reflection;
using System.Windows.Forms;

internal static class Bootstrap
{
    [STAThread]
    private static int Main()
    {
        string programFiles = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
        string directory = Path.Combine(programFiles, "DefendTClod-Setup-" + Guid.NewGuid().ToString("N"));
        try
        {
            if (MessageBox.Show(
                "Install DefendTClod in Program Files and add it to the Start menu?",
                "DefendTClod Setup",
                MessageBoxButtons.OKCancel,
                MessageBoxIcon.Question) != DialogResult.OK)
            {
                return 0;
            }
            Directory.CreateDirectory(directory);
            Extract("DefendTClod.exe", directory);
            Extract("setup.ps1", directory);
            Extract("LICENSE", directory);
            string windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
            string powerShell = Path.Combine(windows, @"System32\WindowsPowerShell\v1.0\powershell.exe");
            string version = Assembly.GetExecutingAssembly()
                .GetCustomAttribute<AssemblyInformationalVersionAttribute>().InformationalVersion;
            using (Process setup = Process.Start(new ProcessStartInfo
            {
                FileName = powerShell,
                Arguments = "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File \""
                    + Path.Combine(directory, "setup.ps1") + "\" -Version " + version,
                WorkingDirectory = directory,
                UseShellExecute = false,
                CreateNoWindow = true,
            }))
            {
                setup.WaitForExit();
                return setup.ExitCode;
            }
        }
        catch (Exception error)
        {
            MessageBox.Show(error.Message, "DefendTClod Setup", MessageBoxButtons.OK, MessageBoxIcon.Error);
            return 1;
        }
        finally
        {
            try
            {
                if (Directory.Exists(directory))
                {
                    File.Delete(Path.Combine(directory, "DefendTClod.exe"));
                    File.Delete(Path.Combine(directory, "setup.ps1"));
                    File.Delete(Path.Combine(directory, "LICENSE"));
                    Directory.Delete(directory);
                }
            }
            catch (IOException) { }
            catch (UnauthorizedAccessException) { }
        }
    }

    private static void Extract(string name, string directory)
    {
        using (Stream source = Assembly.GetExecutingAssembly().GetManifestResourceStream(name))
        using (FileStream destination = File.Create(Path.Combine(directory, name)))
        {
            source.CopyTo(destination);
        }
    }
}
