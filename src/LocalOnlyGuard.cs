// Application-scoped Windows Filtering Platform guard. No global firewall/profile changes.
// SDK layouts/constants verified against microsoft/win32metadata WinSDK headers.
using System;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;

public static class LocalOnlyGuard {
    const uint NotFound = 0x80320003, AlreadyExists = 0x80320009;
    const string Label = "Windows App Local-Only Guard v1";
    static readonly Guid Sub = new Guid("c532d11b-d1c2-466c-9b3c-d983b33df079");
    static readonly Guid App = new Guid("d78e1e87-8644-4ea5-9437-d809ecefc971");
    static readonly Guid Flags = new Guid("632ce23b-5167-435c-86d7-e903684aa80c");
    static readonly Guid[] Layers = {
        new Guid("c38d57d1-05a7-4c33-904f-7fbceee60e82"),
        new Guid("4a72393b-319f-44bc-84c3-ba54dcb3b6b4"),
        new Guid("e1cd9fe7-f4b5-4273-96c0-592e487b8650"),
        new Guid("a3b42c97-9f04-4672-b87e-cee9c483257f")
    };
    [StructLayout(LayoutKind.Sequential)] struct Display { public IntPtr name, description; }
    [StructLayout(LayoutKind.Sequential)] struct Blob { public uint size; public IntPtr data; }
    [StructLayout(LayoutKind.Explicit)] struct ValueUnion { [FieldOffset(0)] public ulong integer; [FieldOffset(0)] public IntPtr pointer; }
    [StructLayout(LayoutKind.Sequential)] struct Value { public uint type; public ValueUnion value; }
    [StructLayout(LayoutKind.Sequential)] struct Condition { public Guid field; public uint match; public Value value; }
    [StructLayout(LayoutKind.Sequential)] struct Action { public uint type; public Guid key; }
    [StructLayout(LayoutKind.Explicit, Size=16)] struct Context { [FieldOffset(0)] public ulong raw; [FieldOffset(0)] public Guid key; }
    [StructLayout(LayoutKind.Sequential)] struct Filter {
        public Guid key; public Display display; public uint flags; public IntPtr provider;
        public Blob data; public Guid layer, subLayer; public Value weight;
        public uint conditionCount; public IntPtr conditions; public Action action;
        public Context context; public IntPtr reserved; public ulong id; public Value effectiveWeight;
    }
    [StructLayout(LayoutKind.Sequential)] struct SubLayer {
        public Guid key; public Display display; public uint flags; public IntPtr provider;
        public Blob data; public ushort weight;
    }
    [DllImport("fwpuclnt.dll", CharSet=CharSet.Unicode)] static extern uint FwpmEngineOpen0(string server,uint auth,IntPtr identity,IntPtr session,out IntPtr handle);
    [DllImport("fwpuclnt.dll")] static extern uint FwpmEngineClose0(IntPtr h);
    [DllImport("fwpuclnt.dll")] static extern uint FwpmTransactionBegin0(IntPtr h,uint flags);
    [DllImport("fwpuclnt.dll")] static extern uint FwpmTransactionCommit0(IntPtr h);
    [DllImport("fwpuclnt.dll")] static extern uint FwpmTransactionAbort0(IntPtr h);
    [DllImport("fwpuclnt.dll", CharSet=CharSet.Unicode)] static extern uint FwpmGetAppIdFromFileName0(string file,out IntPtr appId);
    [DllImport("fwpuclnt.dll")] static extern uint FwpmSubLayerAdd0(IntPtr h,ref SubLayer s,IntPtr sd);
    [DllImport("fwpuclnt.dll")] static extern uint FwpmSubLayerGetByKey0(IntPtr h,ref Guid key,out IntPtr s);
    [DllImport("fwpuclnt.dll")] static extern uint FwpmSubLayerDeleteByKey0(IntPtr h,ref Guid key);
    [DllImport("fwpuclnt.dll")] static extern uint FwpmFilterAdd0(IntPtr h,ref Filter f,IntPtr sd,out ulong id);
    [DllImport("fwpuclnt.dll")] static extern uint FwpmFilterGetByKey0(IntPtr h,ref Guid key,out IntPtr f);
    [DllImport("fwpuclnt.dll")] static extern uint FwpmFilterDeleteByKey0(IntPtr h,ref Guid key);
    [DllImport("fwpuclnt.dll")] static extern uint FwpmFilterGetSecurityInfoByKey0(IntPtr h,ref Guid key,uint info,out IntPtr owner,out IntPtr group,out IntPtr dacl,out IntPtr sacl,out IntPtr sd);
    [DllImport("fwpuclnt.dll")] static extern uint FwpmFilterSetSecurityInfoByKey0(IntPtr h,ref Guid key,uint info,IntPtr owner,IntPtr group,IntPtr dacl,IntPtr sacl);
    [DllImport("advapi32.dll")] static extern uint GetSecurityDescriptorLength(IntPtr sd);
    [DllImport("fwpuclnt.dll")] static extern void FwpmFreeMemory0(ref IntPtr p);
    static void Check(uint result,string action) { if(result!=0) throw new InvalidOperationException(action+" failed: 0x"+result.ToString("X8")); }
    static Guid Key(string file,int index) {
        using(var sha=SHA256.Create()) {
            var hash=sha.ComputeHash(Encoding.UTF8.GetBytes(Label+"|"+Path.GetFullPath(file).ToLowerInvariant()+"|"+index));
            var bytes=new byte[16]; Array.Copy(hash,bytes,16); return new Guid(bytes);
        }
    }
    static Display MakeDisplay(string text) { return new Display { name=Marshal.StringToHGlobalUni(text), description=Marshal.StringToHGlobalUni("Blocks only this executable's non-loopback IPv4/IPv6 connections; agent subprocesses are not included.") }; }
    static void FreeDisplay(Display d) { Marshal.FreeHGlobal(d.name); Marshal.FreeHGlobal(d.description); }
    static void VerifySubLayer(IntPtr h) {
        Guid key=Sub; IntPtr p; Check(FwpmSubLayerGetByKey0(h,ref key,out p),"Read sublayer");
        try { var s=(SubLayer)Marshal.PtrToStructure(p,typeof(SubLayer)); if(Marshal.PtrToStringUni(s.display.name)!=Label) throw new InvalidOperationException("Sublayer collision; refusing to alter existing objects."); }
        finally { FwpmFreeMemory0(ref p); }
    }
    static bool Present(IntPtr h,string file,int index,IntPtr appId) {
        Guid key=Key(file,index);IntPtr p;uint result=FwpmFilterGetByKey0(h,ref key,out p);
        if(result==NotFound)return false;Check(result,"Read filter");
        try {
            var f=(Filter)Marshal.PtrToStructure(p,typeof(Filter));
            if(f.subLayer!=Sub||f.layer!=Layers[index]||f.action.type!=0x1001||(f.flags&1)!=1||f.conditionCount!=2||Marshal.PtrToStringUni(f.display.name)!=Label)
                throw new InvalidOperationException("Filter collision or unexpected policy; refusing to replace it. layer="+f.layer+" sub="+f.subLayer+" action="+f.action.type+" flags="+f.flags+" conditions="+f.conditionCount+" name="+Marshal.PtrToStringUni(f.display.name));
            var a=(Condition)Marshal.PtrToStructure(f.conditions,typeof(Condition));
            var b=(Condition)Marshal.PtrToStructure(IntPtr.Add(f.conditions,Marshal.SizeOf(typeof(Condition))),typeof(Condition));
            if(a.field!=App||a.match!=0||a.value.type!=12||b.field!=Flags||b.match!=8||b.value.type!=3||b.value.value.integer!=1)
                throw new InvalidOperationException("Unexpected filter conditions.");
            if(appId!=IntPtr.Zero) {
                var expected=(Blob)Marshal.PtrToStructure(appId,typeof(Blob));var actual=(Blob)Marshal.PtrToStructure(a.value.value.pointer,typeof(Blob));
                if(expected.size!=actual.size)throw new InvalidOperationException("Unexpected application identity.");
                var x=new byte[expected.size];var y=new byte[actual.size];Marshal.Copy(expected.data,x,0,x.Length);Marshal.Copy(actual.data,y,0,y.Length);
                for(int i=0;i<x.Length;i++)if(x[i]!=y[i])throw new InvalidOperationException("Unexpected application identity.");
            }
            return true;
        } finally { FwpmFreeMemory0(ref p); }
    }
    static void GrantCurrentUserRead(IntPtr h,string file,int index) {
        // A normal launcher must read our filter, not delete or modify it. Preserve the
        // existing DACL and add only FWPM_ACTRL_READ (0x80) for this user's exact SID.
        Guid key=Key(file,index);IntPtr owner,group,dacl,sacl,sd;
        Check(FwpmFilterGetSecurityInfoByKey0(h,ref key,4,out owner,out group,out dacl,out sacl,out sd),"Read filter ACL");
        try {
            var binary=new byte[GetSecurityDescriptorLength(sd)];Marshal.Copy(sd,binary,0,binary.Length);
            var descriptor=new RawSecurityDescriptor(binary,0);var acl=descriptor.DiscretionaryAcl;
            if(acl==null)throw new InvalidOperationException("Unexpected unrestricted filter ACL.");
            var user=WindowsIdentity.GetCurrent().User;bool found=false;
            foreach(GenericAce entry in acl) {
                var ace=entry as CommonAce;
                if(ace!=null&&ace.AceQualifier==AceQualifier.AccessAllowed&&ace.SecurityIdentifier.Equals(user)&&(ace.AccessMask&0x80)==0x80){found=true;break;}
            }
            if(found)return;
            acl.InsertAce(acl.Count,new CommonAce(AceFlags.None,AceQualifier.AccessAllowed,0x80,user,false,null));
            var bytes=new byte[acl.BinaryLength];acl.GetBinaryForm(bytes,0);IntPtr pointer=Marshal.AllocHGlobal(bytes.Length);
            try {Marshal.Copy(bytes,0,pointer,bytes.Length);Check(FwpmFilterSetSecurityInfoByKey0(h,ref key,4,IntPtr.Zero,IntPtr.Zero,pointer,IntPtr.Zero),"Allow own-user filter read");}
            finally {Marshal.FreeHGlobal(pointer);}
        }finally {FwpmFreeMemory0(ref sd);}
    }
    static int Policy(string verb,string file) {
        file=Path.GetFullPath(file);IntPtr h=IntPtr.Zero,appId=IntPtr.Zero;bool transaction=false;
        try {
            Check(FwpmEngineOpen0(null,10,IntPtr.Zero,IntPtr.Zero,out h),"Open filtering engine");
            if(verb!="remove") {if(!File.Exists(file))throw new FileNotFoundException("Executable not found",file);Check(FwpmGetAppIdFromFileName0(file,out appId),"Resolve application");}
            if(verb=="status") {
                int count=0;for(int i=0;i<Layers.Length;i++)if(Present(h,file,i,appId))count++;
                Console.WriteLine("{\"filters\":"+count+",\"expected\":4,\"enforced\":"+(count==4?"true":"false")+"}");return count==4?0:3;
            }
            Check(FwpmTransactionBegin0(h,0),"Begin transaction");transaction=true;
            if(verb=="add") {
                var sub=new SubLayer { key=Sub,display=MakeDisplay(Label),flags=1,weight=65535 };
                try {uint result=FwpmSubLayerAdd0(h,ref sub,IntPtr.Zero);if(result!=AlreadyExists)Check(result,"Add sublayer");else VerifySubLayer(h);}
                finally {FreeDisplay(sub.display);}
                for(int i=0;i<Layers.Length;i++) {
                    if(Present(h,file,i,appId))continue;
                    int size=Marshal.SizeOf(typeof(Condition));IntPtr conditions=Marshal.AllocHGlobal(size*2);
                    var display=MakeDisplay(Label);
                    try {
                        var app=new Condition { field=App,match=0,value=new Value { type=12,value=new ValueUnion { pointer=appId } } };
                        var flags=new Condition { field=Flags,match=8,value=new Value { type=3,value=new ValueUnion { integer=1 } } };
                        Marshal.StructureToPtr(app,conditions,false);Marshal.StructureToPtr(flags,IntPtr.Add(conditions,size),false);
                        var f=new Filter { key=Key(file,i),display=display,flags=1,layer=Layers[i],subLayer=Sub,
                            weight=new Value { type=1,value=new ValueUnion { integer=15 } },conditionCount=2,conditions=conditions,action=new Action { type=0x1001 } };
                        ulong id;Check(FwpmFilterAdd0(h,ref f,IntPtr.Zero,out id),"Add application filter");
                    }finally{FreeDisplay(display);Marshal.FreeHGlobal(conditions);}
                }
            } else if(verb=="remove") {
                for(int i=0;i<Layers.Length;i++) {if(Present(h,file,i,IntPtr.Zero)){Guid key=Key(file,i);Check(FwpmFilterDeleteByKey0(h,ref key),"Remove owned filter");}}
                // Keep our empty sublayer: other guarded applications can still use it.
            } else throw new ArgumentException("Expected add, remove or status.");
            Check(FwpmTransactionCommit0(h),"Commit transaction");transaction=false;
            if(verb=="add")for(int i=0;i<Layers.Length;i++)GrantCurrentUserRead(h,file,i);
            Console.WriteLine("{\"success\":true,\"operation\":\""+verb+"\"}");return 0;
        }finally{if(transaction)FwpmTransactionAbort0(h);if(appId!=IntPtr.Zero)FwpmFreeMemory0(ref appId);if(h!=IntPtr.Zero)FwpmEngineClose0(h);}
    }
    static int Probe(string host,string port) {
        using(var tcp=new TcpClient(host.Contains(":")?AddressFamily.InterNetworkV6:AddressFamily.InterNetwork)) {
            try {var task=tcp.ConnectAsync(host,int.Parse(port));if(!task.Wait(5000))throw new TimeoutException("connect timeout");Console.WriteLine("{\"connected\":true}");return 0;}
            catch(Exception error) {while(error.InnerException!=null)error=error.InnerException;var socket=error as SocketException;Console.WriteLine("{\"connected\":false,\"socketError\":\""+(socket==null?error.GetType().Name:socket.SocketErrorCode.ToString())+"\"}");return socket!=null&&socket.SocketErrorCode==SocketError.AccessDenied?10:11;}
        }
    }
    public static int Main(string[] args) {
        try {if(args.Length==3&&args[0]=="probe")return Probe(args[1],args[2]);if(args.Length!=2)throw new ArgumentException("Usage: LocalOnlyGuard add|remove|status executable OR probe host port");return Policy(args[0],args[1]);}
        catch(Exception e){Console.Error.WriteLine(e.Message);return 1;}
    }
}
