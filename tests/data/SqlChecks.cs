// Stand-ins with the names of sqlite-net, Microsoft.Data.Sqlite, Xamarin.Forms
// and Mono.Android types, so SqlChecks.dll calls them through member references
// like a real app.
namespace SQLite
{
    using System.Collections.Generic;
    using System.Threading.Tasks;
    public class SQLiteConnection
    {
        public int Execute(string query, params object[] args) { return 0; }
        public List<T> Query<T>(string query, params object[] args) { return null; }
    }
    public class SQLiteAsyncConnection
    {
        public Task<List<T>> QueryAsync<T>(string query, params object[] args) { return null; }
    }
}
namespace Microsoft.Data.Sqlite
{
    public class SqliteParameterCollection { public void AddWithValue(string n, object v) { } }
    public class SqliteCommand
    {
        public SqliteCommand() { }
        public SqliteCommand(string sql) { }
        public string CommandText { get; set; }
        public SqliteParameterCollection Parameters { get; }
        public int ExecuteNonQuery() { return 0; }
    }
}
namespace Xamarin.Forms
{
    public class InputView { public string Text { get; set; } }
    public class Entry : InputView { }
}
namespace Android.Content
{
    public class Intent
    {
        public string GetStringExtra(string name) { return null; }
        public int GetIntExtra(string name, int value) { return 0; }
    }
}
namespace Android.Widget
{
    public class TextView { public string Text { get; set; } }
    public class EditText : TextView { }
}
namespace Android.Database.Sqlite
{
    public class SQLiteDatabase
    {
        public void ExecSQL(string sql) { }
        public object RawQuery(string sql, string[] args) { return null; }
    }
}
// Source of SqlChecks.dll (optimized) and SqlChecksDebug.dll, compiled
// fixtures of tests/test_ilflow.py. "Bad" methods build SQL from what a user
// or another app sends, "Good" ones do not.
using System.Collections.Generic;
using System.Text;
using System.Threading.Tasks;
using Android.Content;
using Android.Database.Sqlite;
using Android.Widget;
using Microsoft.Data.Sqlite;
using SQLite;
using Xamarin.Forms;

namespace BankApp
{
    public interface IRepo { void Find(string who); void Count(string who); }
    public class Repo : IRepo
    {
        SQLiteConnection db = new SQLiteConnection();
        public void Find(string who) { db.Execute("SELECT * FROM t WHERE n='" + who + "'"); }
        public void Count(string who) { db.Execute("SELECT COUNT(*) FROM t WHERE n=?", who); }
    }
    public abstract class Store { public abstract void Drop(string table); }
    public class SqlStore : Store
    {
        SQLiteConnection db = new SQLiteConnection();
        public override void Drop(string table) { db.Execute("DROP TABLE " + table); }
    }
    public class Unrelated      // the same method name, but not a Store
    {
        SQLiteConnection db = new SQLiteConnection();
        public void Drop(string table) { db.Execute("DROP TABLE " + table); }
    }
    public class Page
    {
        Entry name = new Entry();
        EditText box = new EditText();
        SQLiteConnection db = new SQLiteConnection();
        SQLiteAsyncConnection adb = new SQLiteAsyncConnection();
        SQLiteDatabase droid = new SQLiteDatabase();
        string last;
        string color;

        // ---- in one method
        public void BadConcat() { db.Execute("DELETE FROM t WHERE n='" + name.Text + "'"); }
        public void BadInterpolated(int n)
        {
            db.Execute($"UPDATE t SET a={n} WHERE n='{name.Text}'");
        }
        public void BadFormatMany()
        {
            db.Execute(string.Format("{0}{1}{2}{3}", "SELECT ", "* FROM t ", "WHERE n=", name.Text));
        }
        public void BadBuilder()
        {
            var sql = new StringBuilder();
            sql.Append("SELECT * FROM t WHERE n='");
            sql.Append(box.Text.Trim());
            sql.Append("'");
            droid.RawQuery(sql.ToString(), null);
        }
        public void BadBranch(bool exact)
        {
            string q = "SELECT * FROM t WHERE n=" + (exact ? name.Text : "'x'");
            droid.ExecSQL(q);
        }
        public void BadCommandText(Intent intent)
        {
            var c = new SqliteCommand();
            c.CommandText = "SELECT * FROM t WHERE id=" + intent.GetStringExtra("id");
            c.ExecuteNonQuery();
        }
        public void BadCommandNew(Intent intent)
        {
            new SqliteCommand("DROP TABLE " + intent.GetStringExtra("t")).ExecuteNonQuery();
        }

        // ---- through helpers, fields and async state machines
        public void CallsFind() { BadHelper(name.Text); }
        void BadHelper(string who) { db.Query<string>("SELECT * FROM t WHERE n='" + who + "'"); }
        public Task CallsAsync() { return BadAsync(name.Text); }
        async Task<List<string>> BadAsync(string who)
        {
            await Task.Delay(1);
            return await adb.QueryAsync<string>("SELECT * FROM t WHERE n='" + who + "'");
        }
        public void Remember() { last = name.Text; }
        public void BadField() { db.Execute("DELETE FROM t WHERE n=" + last); }
        static string Where(string v) { return " WHERE n='" + v + "'"; }
        public void BadReturn() { db.Execute("DELETE FROM t" + Where(name.Text)); }

        public void CallsInterface(IRepo repo) { repo.Find(name.Text); }
        public void CallsAbstract(Store store) { store.Drop(name.Text); }
        public void CallsSafely(IRepo repo) { repo.Count(name.Text); }

        // ---- safe
        public void GoodBound() { db.Execute("DELETE FROM t WHERE n=?", name.Text); }
        public void GoodParameter()
        {
            var c = new SqliteCommand("SELECT * FROM t WHERE n=$n");
            c.Parameters.AddWithValue("$n", name.Text);
            c.ExecuteNonQuery();
        }
        public void GoodConstant() { db.Execute("DELETE FROM " + "t"); }
        public void GoodNumber(Intent intent)
        {
            db.Execute("DELETE FROM t WHERE id=" + intent.GetIntExtra("id", 0));
            db.Execute("DELETE FROM t WHERE id=" + int.Parse(name.Text));
        }
        public void GoodEscaped()
        {
            db.Execute("DELETE FROM t WHERE n='" + name.Text.Replace("'", "''") + "'");
        }
        public void GoodReused()
        {
            string s = name.Text;
            box.Text = s;
            s = "DELETE FROM t";
            db.Execute(s);
        }
        public void GoodUncalled(string table) { db.Execute("DELETE FROM " + table); }
        public void SetColor() { color = "red"; }
        public void GoodField() { db.Execute("DELETE FROM t WHERE c=" + color); }
        public void GoodOtherReturn() { db.Execute("DELETE FROM t" + Where("x")); }
    }
}
