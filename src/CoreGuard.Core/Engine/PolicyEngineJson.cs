using System.Text.Json;
using System.Text.Json.Serialization;
using CoreGuard.Core.Models;

namespace CoreGuard.Core.Engine;

public static class PolicyEngineJson
{
    public static JsonSerializerOptions Options { get; } = CreateOptions();

    private static JsonSerializerOptions CreateOptions()
    {
        var opts = new JsonSerializerOptions
        {
            PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
            PropertyNameCaseInsensitive = true,
            WriteIndented = true
        };
        opts.Converters.Add(new JsonStringEnumConverter(JsonNamingPolicy.CamelCase));
        return opts;
    }

    public static string SerializeState(PolicyEngine engine) =>
        JsonSerializer.Serialize(engine, Options);

    public static PolicyEngine DeserializeState(string json)
    {
        var engine = JsonSerializer.Deserialize<PolicyEngine>(json, Options)
            ?? throw new JsonException("Deserialized PolicyEngine state was null.");
        engine.NormalizeAfterDeserialization();
        return engine;
    }

    public static string SerializeBackup(CoreGuardBackupPayload payload) =>
        JsonSerializer.Serialize(payload, Options);

    public static CoreGuardBackupPayload DeserializeBackup(string json) =>
        JsonSerializer.Deserialize<CoreGuardBackupPayload>(json, Options)
        ?? throw new JsonException("Deserialized CoreGuardBackupPayload was null.");
}
