using System.Net.Http;
using System.Text;

namespace Acme.Notifications
{
    public static class Teams
    {
        // Incoming webhook for the platform team channel.
        private const string Hook = "__TEAMS_WEBHOOK__";

        public static void Send(HttpClient client, string text)
        {
            var body = new StringContent("{\"text\":\"" + text + "\"}", Encoding.UTF8, "application/json");
            client.PostAsync(Hook, body).Wait();
        }
    }
}
