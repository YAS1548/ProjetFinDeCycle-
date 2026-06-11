namespace MyEDR.Core.Models;

public enum EventSourceDto
{
    ETW,
    WMI,
    SYSMON,
    Unknown
}

public enum EventTypeDto
{
    ProcessCreate,
    ProcessTerminate,
    ProcessAccess,
    ModuleLoad,
    NetworkConnect,
    NetworkTraffic,
    FileCreate,
    FileRead,
    FileWrite,
    FileDelete,
    RegistryModify,
    RegistryCreate,
    RegistrySetValue,
    RegistryDelete,
    RegistryRename,
    PrivilegeChange,
    GenericObjectOperation,
    Unknown
}

public sealed class SecurityEventDto
{
    public EventSourceDto Source { get; set; } = EventSourceDto.Unknown;
    public EventTypeDto Type { get; set; } = EventTypeDto.Unknown;
    public ulong TimestampMs { get; set; }

    public uint Pid { get; set; }
    public uint Ppid { get; set; }

    public string ProcessGuid { get; set; } = string.Empty;
    public string ParentGuid { get; set; } = string.Empty;

    public string ProcessName { get; set; } = string.Empty;
    public string ParentProcessName { get; set; } = string.Empty;
    public string CommandLine { get; set; } = string.Empty;
    public string ImagePath { get; set; } = string.Empty;
    public string User { get; set; } = string.Empty;
    public string MachineName { get; set; } = string.Empty;

    public string SrcIp { get; set; } = string.Empty;
    public string DstIp { get; set; } = string.Empty;
    public ushort DstPort { get; set; }

    public string Details { get; set; } = string.Empty;
    public Dictionary<string, string> Attributes { get; set; } = new();
}

