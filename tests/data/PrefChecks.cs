// Stand-ins with the names of Xamarin.Essentials, MAUI and Mono.Android types,
// so PrefChecks.dll calls them through member references like a real app.
namespace Xamarin.Essentials
{
    public static class Preferences
    {
        public static void Set(string key, string value) { }
        public static void Set(string key, bool value) { }
    }
}
namespace Android.Content
{
    public interface ISharedPreferencesEditor
    {
        ISharedPreferencesEditor PutString(string key, string value);
        bool Commit();
    }
}
// Source of PrefChecks.dll, a compiled fixture of tests/test_dotnet.py.
// "Bad" methods keep a secret in preferences, "Good" ones do not.
using Android.Content;
using Xamarin.Essentials;

namespace BankApp
{
    public class Settings
    {
        public void BadEssentials(string pw) { Preferences.Set("user_password", pw); }
        public void BadEditor(ISharedPreferencesEditor e, string t)
        {
            e.PutString("auth_token", t).Commit();
        }
        public void GoodTheme(string theme) { Preferences.Set("theme", theme); }
        public void GoodFlag() { Preferences.Set("remember_password", true); }
        public void GoodEditor(ISharedPreferencesEditor e, string lang)
        {
            e.PutString("language", lang).Commit();
        }
    }
}
