// Purpose-built, harmless UAC test sample for SENTINEL real-VM verification.
//
// It is NOT malware and does nothing persistent:
//   1. Reports whether its own token is elevated.
//   2. Writes a unique marker string under the test-only key
//      HKLM\SOFTWARE\SentinelElevationTest (machine-wide, so it only succeeds elevated).
//   3. Reads the marker back.
//   4. Deletes the test-only key again, so no registry state is left behind.
//   5. Writes the outcome to C:\Sentinel\elevation-result.json for the host to verify.
//
// The executable is built with SentinelElevationTest.manifest, which requests
// requireAdministrator, so launching it unelevated makes Windows raise the normal UAC prompt.
using System;
using System.IO;
using System.Security.Principal;
using System.Text;
using System.Threading;
using Microsoft.Win32;

internal static class Program
{
    private const string KeyPath = @"SOFTWARE\SentinelElevationTest";
    private const string ResultPath = @"C:\Sentinel\elevation-result.json";

    private static bool IsElevated()
    {
        using (WindowsIdentity identity = WindowsIdentity.GetCurrent())
        {
            WindowsPrincipal principal = new WindowsPrincipal(identity);
            return principal.IsInRole(WindowsBuiltInRole.Administrator);
        }
    }

    private static string JsonEscape(string value)
    {
        if (value == null)
        {
            return "null";
        }
        return "\"" + value.Replace("\\", "\\\\").Replace("\"", "\\\"") + "\"";
    }

    private static void Main()
    {
        string guid = Guid.NewGuid().ToString("N");
        bool elevated = IsElevated();
        bool written = false;
        bool readBack = false;
        bool deleted = false;
        string error = null;
        string marker = null;

        try
        {
            using (RegistryKey key = Registry.LocalMachine.CreateSubKey(KeyPath))
            {
                key.SetValue("Marker", guid, RegistryValueKind.String);
                key.SetValue("ElevatedAtUtc", DateTime.UtcNow.ToString("o"), RegistryValueKind.String);
            }
            written = true;

            using (RegistryKey key = Registry.LocalMachine.OpenSubKey(KeyPath))
            {
                marker = key == null ? null : (string)key.GetValue("Marker");
            }
            readBack = marker == guid;
        }
        catch (Exception ex)
        {
            error = ex.GetType().Name + ": " + ex.Message;
        }
        finally
        {
            try
            {
                Registry.LocalMachine.DeleteSubKeyTree(KeyPath, false);
                deleted = true;
            }
            catch (Exception ex)
            {
                if (error == null)
                {
                    error = "delete: " + ex.Message;
                }
            }
        }

        StringBuilder json = new StringBuilder();
        json.Append("{");
        json.Append("\"kind\": \"sentinel_elevation_test\",");
        json.Append("\"elevated\": " + (elevated ? "true" : "false") + ",");
        json.Append("\"user\": " + JsonEscape(WindowsIdentity.GetCurrent().Name) + ",");
        json.Append("\"marker_guid\": " + JsonEscape(guid) + ",");
        json.Append("\"marker_written\": " + (written ? "true" : "false") + ",");
        json.Append("\"marker_read_back\": " + (readBack ? "true" : "false") + ",");
        json.Append("\"marker_deleted\": " + (deleted ? "true" : "false") + ",");
        json.Append("\"error\": " + JsonEscape(error) + ",");
        json.Append("\"completed_at_utc\": " + JsonEscape(DateTime.UtcNow.ToString("o")));
        json.Append("}");

        try
        {
            string directory = Path.GetDirectoryName(ResultPath);
            if (!string.IsNullOrEmpty(directory))
            {
                Directory.CreateDirectory(directory);
            }
            File.WriteAllText(ResultPath, json.ToString(), new UTF8Encoding(false));
        }
        catch
        {
            // The result file is diagnostic only; never fail the test because of it.
        }

        // Stay alive briefly so the host observation window can see the process.
        Thread.Sleep(5000);
    }
}
