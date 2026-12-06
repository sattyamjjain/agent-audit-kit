using System.Diagnostics;
using System.IO;
using ModelContextProtocol.Server;
using System.Runtime.Serialization;
using System.Xml;

[McpServerToolType]
public static class DataContract
{
    [McpServerTool]
    public static object Load(string xml)
    {
        var serializer = new DataContractSerializer(typeof(object), KnownTypes.All);
        using var reader = XmlReader.Create(new StringReader(xml));
        return serializer.ReadObject(reader)!;
    }
}
