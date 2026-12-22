// Source of CertChecks.dll and CertChecksDebug.dll, the compiled fixtures of
// tests/test_dotnet.py. "Bad" methods accept any certificate, "Good" ones
// do not.
using System;
using System.Net;
using System.Net.Http;
using System.Net.Security;
using System.Security.Cryptography.X509Certificates;

namespace BankApp
{
    public class Checks
    {
        public void BadGlobalLambda()
        {
            ServicePointManager.ServerCertificateValidationCallback =
                (sender, cert, chain, errors) => true;
        }

        public HttpClient BadHandler()
        {
            var handler = new HttpClientHandler();
            handler.ServerCertificateCustomValidationCallback =
                (message, cert, chain, errors) => { return true; };
            return new HttpClient(handler);
        }

        public void BadNamedMethod()
        {
            ServicePointManager.ServerCertificateValidationCallback = AcceptAll;
        }

        public void BadLogsThenAccepts()
        {
            ServicePointManager.ServerCertificateValidationCallback =
                (sender, cert, chain, errors) =>
                {
                    Console.WriteLine(cert.Subject);
                    return true;
                };
        }

        public SslStream BadStream(System.IO.Stream inner)
        {
            return new SslStream(inner, false, AcceptAll, null);
        }

        public HttpClientHandler BadBuiltIn()
        {
            return new HttpClientHandler
            {
                ServerCertificateCustomValidationCallback =
                    HttpClientHandler.DangerousAcceptAnyServerCertificateValidator
            };
        }

        // Keepass2Android's shape: a property that hands the callback out
        public RemoteCertificateValidationCallback BadReturned(int mode)
        {
            switch (mode)
            {
                case 0: return (sender, cert, chain, errors) => true;
                case 1: return (sender, cert, chain, errors) => errors == 0;
                default: return null;
            }
        }

        RemoteCertificateValidationCallback kept;

        public void BadKept()
        {
            kept = AcceptAll;
        }

        public RemoteCertificateValidationCallback GoodReturned()
        {
            return (sender, cert, chain, errors) => errors == 0;
        }

        public void GoodChecksErrors()
        {
            ServicePointManager.ServerCertificateValidationCallback =
                (sender, cert, chain, errors) => errors == SslPolicyErrors.None;
        }

        public void GoodPins(string pin)
        {
            ServicePointManager.ServerCertificateValidationCallback =
                (sender, cert, chain, errors) =>
                {
                    if (cert.GetCertHashString() != pin)
                        return false;
                    return true;
                };
        }

        public void GoodThrows()
        {
            ServicePointManager.ServerCertificateValidationCallback =
                (sender, cert, chain, errors) =>
                {
                    if (errors != SslPolicyErrors.None)
                        throw new InvalidOperationException();
                    return true;
                };
        }

        public void GoodUnrelatedLambda()
        {
            Predicate<int> always = x => true;
            Console.WriteLine(always(1));
            ServicePointManager.ServerCertificateValidationCallback = null;
        }

        static bool AcceptAll(object sender, X509Certificate cert,
                              X509Chain chain, SslPolicyErrors errors)
        {
            return true;
        }
    }
}
