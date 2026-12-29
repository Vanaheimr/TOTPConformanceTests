// Public conformance data only. Keep the serialized JSON text intact across processes.
using Newtonsoft.Json;
using Newtonsoft.Json.Linq;
using org.GraphDefined.Vanaheimr.Hermod;
using Core = org.GraphDefined.Vanaheimr.TOTP.TOTPGenerator;

static object? Execute(JObject row)
{
    if (!TOTPConfig.TryParse(JObject.Parse((string)row["json"]!), out var c, out _))
        return null;
    if (row["timestamp"] is null)
        return c.ToJSON().ToString(Formatting.None);

    var at = DateTimeOffset.FromUnixTimeMilliseconds((long)row["timestamp"]!);
    if (row["token"] is not null)
        return Core.VerifyTOTP((string)row["token"]!, c.SharedSecret, c.ValidityTime,
                               c.Length, c.Alphabet, at, HashAlgorithm: c.HashAlgorithm,
                               TLSChannelBinding: c.TLSChannelBinding == true);
    var token = Core.GenerateTOTPs(c.SharedSecret, c.ValidityTime, c.Length, c.Alphabet,
                                   at, HashAlgorithm: c.HashAlgorithm).Current;
    if (row["template"] is null)
        return token;
    var p = row["params"]!;
    return Core.ProcessURLTemplate((string)row["template"]!, token, (string?)p["version"],
        (string?)p["chargingStationId"], (string?)p["evseId"],
        EVRoamingEVSEId: (string?)p["evRoamingEVSEId"]);
}

foreach (var row in JArray.Parse(Console.In.ReadToEnd()).Cast<JObject>())
    Console.WriteLine(JsonConvert.SerializeObject(Execute(row)));
