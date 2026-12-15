using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Web.Script.Serialization;
using System.Windows.Forms;
using Microsoft.Win32;
[assembly:System.Reflection.AssemblyTitle("UdayBathojuMTC Lab - Windows Inventory")]
[assembly:System.Reflection.AssemblyVersion("1.0.0.0")]
internal static class Inventory {
 static readonly List<object> assets = new List<object>();
 static readonly List<string> limits = new List<string>();
 const string Title = "UdayBathojuMTC Lab | Windows inventory";
 static void Add(string kind,string name,string location,string usage,string evidence,string pqc,string recommendation){
  assets.Add(new {kind,name,location,usage,evidence,pqc,recommendation});
 }
 [DllImport("bcrypt.dll",CharSet=CharSet.Unicode,ExactSpelling=true)]
 static extern int BCryptEnumContextFunctions(uint table,string context,uint type,ref uint size,ref IntPtr buffer);
 [DllImport("bcrypt.dll")] static extern void BCryptFreeBuffer(IntPtr buffer);
 [StructLayout(LayoutKind.Sequential)] struct Functions { public uint count; public IntPtr names; }
 static void Suites(){
  IntPtr buf=IntPtr.Zero; uint size=0;
  try {
   if(BCryptEnumContextFunctions(1,"SSL",0x10002,ref size,ref buf)!=0 || buf==IntPtr.Zero)throw new InvalidOperationException();
   var fs=(Functions)Marshal.PtrToStructure(buf,typeof(Functions));
   if(fs.count>3000 || fs.names==IntPtr.Zero)throw new InvalidOperationException();
   for(int i=0;i<fs.count;i++){
    var suite=Marshal.PtrToStringUni(Marshal.ReadIntPtr(fs.names,i*IntPtr.Size));
    if(!String.IsNullOrEmpty(suite))Add("algorithm",suite,"Schannel","Local SSL context entry; negotiation unknown","Configuration","Review","Check effective TLS policy and negotiated groups separately.");
   }
  }catch{limits.Add("Local SSL cipher list unavailable.");}
  finally{if(buf!=IntPtr.Zero)BCryptFreeBuffer(buf);}
 }
 static void Collect(){
  foreach(StoreLocation loc in new[]{StoreLocation.CurrentUser, StoreLocation.LocalMachine})
  foreach(string id in new[]{"My","Root","CA"}){
   string path=loc.ToString()+"\\"+id;
   var store=new X509Store(id,loc);
   try {
    store.Open(OpenFlags.ReadOnly|OpenFlags.OpenExistingOnly);
    var counts=new Dictionary<string,int>();
    foreach(X509Certificate2 c in store.Certificates){
     try{
      var pair=c.PublicKey.Oid.Value+" / "+c.SignatureAlgorithm.Value;
      int n; counts.TryGetValue(pair,out n);counts[pair]=n+1;
     }catch{limits.Add("Unreadable certificate metadata in "+path);}
     finally{c.Reset();}
    }
    foreach(var kv in counts){
     var oid=kv.Key.Split(' ')[0];
     bool classical=Array.IndexOf(new[]{"1.2.840.113549.1.1.1","1.2.840.113549.1.1.10","1.2.840.10045.2.1","1.2.840.10040.4.1","1.3.101.112","1.3.101.113"},oid)>=0;
     Add("certificate",kv.Value+" certificate(s): "+kv.Key,path,"Public key OID / signature OID; binding unknown","Inventory",classical?"Quantum-vulnerable":"Unknown","Map trust dependencies and evaluate ML-DSA interoperability.");
    }
   }catch{limits.Add("Could not read "+path);}finally{store.Close();}
  }
  foreach(string dll in new[]{"bcrypt.dll","ncrypt.dll","crypt32.dll","schannel.dll"}){
   try{var f=FileVersionInfo.GetVersionInfo(Path.Combine(Environment.SystemDirectory,dll));
    Add("library",dll+" "+f.FileVersion,"System32/"+dll,"Installed component; process use unknown","Inventory","Unknown","Check vendor support and application adoption.");
   }catch{limits.Add("Could not inspect "+dll);}
  }
  Suites();
  foreach(string v in new[]{"TLS 1.0","TLS 1.1","TLS 1.2","TLS 1.3"})
  foreach(string role in new[]{"Client","Server"}){
   try{using(var k=Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\"+v+"\\"+role,false)){
    if(k!=null)Add("protocol",v,"Schannel registry / "+role,"Enabled="+k.GetValue("Enabled","unset")+"; DisabledByDefault="+k.GetValue("DisabledByDefault","unset"),"Configuration","Review","Check effective policy and runtime negotiation.");
   }}catch{limits.Add("Could not read "+v+" "+role);}
  }
  limits.Add("No runtime tracing, private keys, third-party application inventory or connection tests. Missing settings do not establish effective defaults.");
 }
 [STAThread] static void Main(){
  Application.EnableVisualStyles();
  if(MessageBox.Show("Collect a local cryptography inventory?\n\nReads certificate algorithm counts, Windows crypto library versions and Schannel configuration. No private keys, automatic upload or installation. Only continue on a device you are authorized to inspect.\n\nChoose Yes to select where to save the JSON report. Cancel the save dialog to stop before collection.",Title,MessageBoxButtons.YesNo,MessageBoxIcon.Question,MessageBoxDefaultButton.Button2)!=DialogResult.Yes)return;
  using(var save=new SaveFileDialog{Title="Save local cryptography inventory",FileName="MTC-Inventory-"+DateTime.Now.ToString("yyyyMMdd-HHmmss")+".json",Filter="JSON report (*.json)|*.json",DefaultExt="json",AddExtension=true,OverwritePrompt=false,CheckPathExists=true,RestoreDirectory=true}){
   if(save.ShowDialog()!=DialogResult.OK)return;
   try{
    string path=Path.GetFullPath(save.FileName);
    if(!path.EndsWith(".json",StringComparison.OrdinalIgnoreCase)||new Uri(path).IsUnc||new DriveInfo(Path.GetPathRoot(path)).DriveType==DriveType.Network)throw new IOException("Select a local .json file.");
    if(File.Exists(path))throw new IOException("Choose a new file name. Existing files are protected.");
    Cursor.Current=Cursors.WaitCursor;
    Collect();
    var json=new JavaScriptSerializer().Serialize(new {mode="host",environment="Windows",target="Local Windows device",timestamp=DateTime.UtcNow.ToString("o"),assets,limitations=limits});
    byte[] bytes=Encoding.UTF8.GetBytes(json);
    if(bytes.Length>2000000||assets.Count>3000)throw new IOException("Report exceeds lab import limits.");
    using(var file=new FileStream(path,FileMode.CreateNew,FileAccess.Write,FileShare.None)){file.Write(bytes,0,bytes.Length);}
    Cursor.Current=Cursors.Default;
    MessageBox.Show("Saved "+assets.Count+" inventory entries.\n\n"+path+"\n\nIn Live Crypto Discovery, choose Host scan and import this report. Review the scope and limitations in the results.",Title);
   }catch(Exception ex){Cursor.Current=Cursors.Default;MessageBox.Show("Unable to save report. "+ex.Message,Title,MessageBoxButtons.OK,MessageBoxIcon.Error);}
  }
 }
}
