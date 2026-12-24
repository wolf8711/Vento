package org.vento.xraylab;

import android.net.Uri;
import android.util.Base64;
import org.json.*;
import java.util.*;
import java.nio.charset.StandardCharsets;

final class TestProfiles {
    static final class Profile {
        final String name, description;
        final JSONObject outbound;
        Profile(String name, String description, JSONObject outbound) {
            this.name=name; this.description=description; this.outbound=outbound;
        }
        @Override public String toString(){ return name+"  ·  "+description; }
    }
    static final class Result {
        final ArrayList<Profile> profiles=new ArrayList<>();
        int skipped;
    }
    static Result parse(String input) throws Exception {
        Result result=new Result();
        if(input==null || input.length()>2_000_000) throw new IllegalArgumentException("Invalid input size");
        parseText(input.trim(),result,0);
        return result;
    }
    private static void parseText(String input,Result result,int depth) throws Exception {
        if(input.isEmpty() || depth>2) return;
        if(input.startsWith("{") || input.startsWith("[")) {
            Object root=new JSONTokener(input).nextValue();
            parseJson(root,result,0);
            return;
        }
        if(!input.contains("://")) {
            for(int flags:new int[]{Base64.DEFAULT, Base64.URL_SAFE|Base64.NO_WRAP}) {
                try {
                    String decoded=new String(Base64.decode(input,flags),StandardCharsets.UTF_8).trim();
                    if(decoded.contains("://")||decoded.startsWith("{")||decoded.startsWith("[")){parseText(decoded,result,depth+1);return;}
                } catch(IllegalArgumentException ignored){}
            }
        }
        for(String line:input.split("\\r?\\n")) {
            line=line.trim();
            if(line.isEmpty()) continue;
            try { result.profiles.add(parseUri(line)); }
            catch(Exception e){result.skipped++;}
            if(result.profiles.size()>=500) break;
        }
    }
    private static void parseJson(Object raw,Result result,int depth) throws Exception {
        if(depth>4||result.profiles.size()>=500)return;
        if(raw instanceof JSONArray) {
            JSONArray a=(JSONArray)raw;
            for(int i=0;i<a.length()&&result.profiles.size()<500;i++)parseJson(a.opt(i),result,depth+1);
            return;
        }
        if(!(raw instanceof JSONObject)){result.skipped++;return;}
        JSONObject obj=(JSONObject)raw;
        JSONArray outbounds=obj.optJSONArray("outbounds");
        if(outbounds!=null) {
            String name=obj.optString("remarks",obj.optString("name",""));
            for(int i=0;i<outbounds.length()&&result.profiles.size()<500;i++) {
                JSONObject o=outbounds.optJSONObject(i);
                if(o==null)continue;
                String protocol=o.optString("protocol");
                if(!supported(protocol)){if(!Arrays.asList("freedom","direct","blackhole","block","dns").contains(protocol))result.skipped++;continue;}
                try {result.profiles.add(validateOutbound(new JSONObject(o.toString()),name));}
                catch(Exception e){result.skipped++;}
            }
        } else {
            try {result.profiles.add(validateOutbound(new JSONObject(obj.toString()),obj.optString("remarks","")));}
            catch(Exception e){result.skipped++;}
        }
    }
    private static String q(Uri uri,String key,String fallback){String value=uri.getQueryParameter(key);return value==null?fallback:value;}
    private static boolean yes(String s){return "1".equals(s)||"true".equalsIgnoreCase(s);}
    private static void require(boolean value){if(!value)throw new IllegalArgumentException("Unsupported or incomplete profile");}
    private static boolean supported(String p) {return Arrays.asList("vless","vmess","hysteria","trojan","shadowsocks").contains(p);}
    private static String decode64(String value) {
        try{return new String(Base64.decode(value,Base64.DEFAULT),StandardCharsets.UTF_8);}
        catch(IllegalArgumentException e){return new String(Base64.decode(value,Base64.URL_SAFE|Base64.NO_WRAP),StandardCharsets.UTF_8);}
    }
    private static String normalizeNetwork(String type){
        if("raw".equals(type))return "tcp";
        if("websocket".equals(type))return "ws";
        if("splithttp".equals(type))return "xhttp";
        return type;
    }
    private static void setTransport(JSONObject stream,String type,String path,String host,String mode,String service,String extra) throws Exception {
        if("xhttp".equals(type)) {
            JSONObject x=new JSONObject().put("path",path.isEmpty()?"/":path).put("mode",mode.isEmpty()?"auto":mode);
            if(!host.isEmpty())x.put("host",host);
            if(!extra.isEmpty())x.put("extra",new JSONObject(extra));
            stream.put("xhttpSettings",x);
        } else if("ws".equals(type)){
            JSONObject ws=new JSONObject().put("path",path.isEmpty()?"/":path);
            if(!host.isEmpty())ws.put("host",host);
            stream.put("wsSettings",ws);
        } else if("grpc".equals(type)){
            require(!service.isEmpty());
            stream.put("grpcSettings",new JSONObject().put("serviceName",service).put("multiMode","multi".equals(mode)));
        } else require("tcp".equals(type));
    }
    private static Profile parseVmess(String text) throws Exception {
        JSONObject j=new JSONObject(decode64(text.substring(8)));
        require(j.optInt("aid",0)==0&&!yes(j.optString("allowInsecure","0"))&&!yes(j.optString("insecure","0")));
        String host=j.optString("add"),type=normalizeNetwork(j.optString("net","tcp"));
        String sec=j.optString("tls","");if(sec.isEmpty())sec="none";
        require(Arrays.asList("none","tls").contains(sec));
        if("tcp".equals(type))require(Arrays.asList("","none").contains(j.optString("type")));
        JSONObject settings=new JSONObject().put("address",host).put("port",j.optInt("port",-1)).put("id",j.optString("id")).put("security",j.optString("scy","auto"));
        JSONObject stream=new JSONObject().put("network",type).put("security",sec);
        setTransport(stream,type,j.optString("path"),j.optString("host"),"grpc".equals(type)?j.optString("type"):j.optString("mode"),j.optString("path"),"");
        if("tls".equals(sec)){
            JSONObject tls=new JSONObject().put("serverName",j.optString("sni",host));
            if(!j.optString("fp").isEmpty())tls.put("fingerprint",j.optString("fp"));
            if(!j.optString("alpn").isEmpty())tls.put("alpn",new JSONArray(Arrays.asList(j.optString("alpn").split(","))));
            stream.put("tlsSettings",tls);
        }
        return validateOutbound(new JSONObject().put("protocol","vmess").put("settings",settings).put("streamSettings",stream),j.optString("ps",""));
    }
    private static Profile parseSs(String text) throws Exception {
        Uri u=Uri.parse(text);
        String name=u.getFragment();
        require(u.getQueryParameter("plugin")==null||u.getQueryParameter("plugin").isEmpty());
        String raw=text.substring(5).split("[#?]",2)[0];
        // SIP002 userinfo or legacy fully base64-encoded authority; preserve password colons.
        boolean legacy=!raw.contains("@");
        if(legacy)raw=decode64(raw);
        int at=raw.lastIndexOf('@');require(at>0);
        String cred=legacy?raw.substring(0,at):Uri.decode(raw.substring(0,at));
        if(!cred.contains(":"))cred=decode64(cred);
        int colon=cred.indexOf(':');require(colon>0&&colon<cred.length()-1);
        Uri endpoint=Uri.parse("ss://"+raw.substring(at+1));
        require(endpoint.getHost()!=null&&endpoint.getPort()>0&&endpoint.getPort()<=65535);
        JSONObject settings=new JSONObject().put("address",endpoint.getHost()).put("port",endpoint.getPort()).put("method",cred.substring(0,colon)).put("password",cred.substring(colon+1));
        return validateOutbound(new JSONObject().put("protocol","shadowsocks").put("settings",settings),name);
    }
    private static Profile parseUri(String text) throws Exception {
        if(text.regionMatches(true,0,"vmess://",0,8))return parseVmess(text);
        if(text.regionMatches(true,0,"ss://",0,5))return parseSs(text);
        Uri uri=Uri.parse(text);
        String scheme=uri.getScheme(),host=uri.getHost();
        int port=uri.getPort();
        require(host!=null&&!host.isEmpty()&&port>0&&port<=65535);
        String user=uri.getUserInfo();
        require(user!=null&&!user.isEmpty());
        JSONObject out=new JSONObject(), settings=new JSONObject(), stream=new JSONObject();
        settings.put("address",host).put("port",port);
        if("vless".equalsIgnoreCase(scheme)||"trojan".equalsIgnoreCase(scheme)) {
            boolean vless="vless".equalsIgnoreCase(scheme);
            require(!yes(q(uri,"allowInsecure","0"))&&!yes(q(uri,"insecure","0")));
            String type=normalizeNetwork(q(uri,"type","tcp")),security=q(uri,"security",vless?"none":"tls");
            require(Arrays.asList("none","tls","reality").contains(security));
            out.put("protocol",vless?"vless":"trojan");
            if(vless){UUID.fromString(user);settings.put("id",user).put("encryption",q(uri,"encryption","none"));}
            else {require(!"none".equals(security));settings.put("password",user);}
            String flow=q(uri,"flow","");
            if(!flow.isEmpty()){require(vless);settings.put("flow",flow);}
            stream.put("network",type).put("security",security);
            setTransport(stream,type,q(uri,"path",""),q(uri,"host",""),q(uri,"mode",""),q(uri,"serviceName",""),q(uri,"extra",""));
            if("tcp".equals(type))require("none".equals(q(uri,"headerType","none")));
            if("reality".equals(security)) {
                String key=q(uri,"pbk",q(uri,"password","")),sni=q(uri,"sni","");
                require(!key.isEmpty()&&!sni.isEmpty());
                JSONObject reality=new JSONObject().put("password",key).put("serverName",sni)
                    .put("fingerprint",q(uri,"fp","chrome")).put("shortId",q(uri,"sid",""));
                String spider=q(uri,"spx","");
                if(!spider.isEmpty())reality.put("spiderX",spider);
                stream.put("realitySettings",reality);
            } else if("tls".equals(security)) {
                JSONObject tls=new JSONObject().put("serverName",q(uri,"sni",host));
                String fp=q(uri,"fp","");
                if(!fp.isEmpty())tls.put("fingerprint",fp);
                String alpn=q(uri,"alpn","");
                if(!alpn.isEmpty())tls.put("alpn",new JSONArray(Arrays.asList(alpn.split(","))));
                String pin=q(uri,"pinSHA256","");
                if(!pin.isEmpty())tls.put("pinnedPeerCertSha256",pin);
                stream.put("tlsSettings",tls);
            }
        } else if("hy2".equalsIgnoreCase(scheme)||"hysteria2".equalsIgnoreCase(scheme)) {
            require(!yes(q(uri,"insecure","0"))&&!yes(q(uri,"allowInsecure","0"))&&q(uri,"obfs","").isEmpty());
            out.put("protocol","hysteria");
            settings.put("version",2);
            stream.put("network","hysteria").put("security","tls")
                .put("hysteriaSettings",new JSONObject().put("version",2).put("auth",user));
            JSONObject tls=new JSONObject().put("serverName",q(uri,"sni",host));
            String pin=q(uri,"pinSHA256","");
            if(!pin.isEmpty())tls.put("pinnedPeerCertSha256",pin);
            stream.put("tlsSettings",tls);
        } else throw new IllegalArgumentException("Unsupported protocol");
        out.put("settings",settings).put("streamSettings",stream);
        return validateOutbound(out,uri.getFragment());
    }
    private static Profile validateOutbound(JSONObject o,String name) throws Exception {
        String protocol=o.optString("protocol");
        require(supported(protocol));
        JSONObject settings=o.getJSONObject("settings");
        if(Arrays.asList("vless","vmess").contains(protocol)&&settings.has("vnext")) {
            JSONArray next=settings.getJSONArray("vnext");
            require(next.length()==1);
            JSONObject server=next.getJSONObject(0);
            JSONArray users=server.getJSONArray("users");
            require(users.length()==1);
            JSONObject flat=new JSONObject(users.getJSONObject(0).toString());
            flat.put("address",server.getString("address")).put("port",server.getInt("port"));
            o.put("settings",flat); settings=flat;
        }
        if(Arrays.asList("trojan","shadowsocks").contains(protocol)&&settings.has("servers")) {
            JSONArray servers=settings.getJSONArray("servers");require(servers.length()==1);
            settings=new JSONObject(servers.getJSONObject(0).toString());o.put("settings",settings);
        }
        String host=settings.optString("address");
        int port=settings.optInt("port",-1);
        require(!host.isEmpty()&&port>0&&port<=65535);
        JSONObject stream=o.optJSONObject("streamSettings");
        if(stream==null){stream=new JSONObject().put("network","tcp").put("security","none");o.put("streamSettings",stream);}
        String network=normalizeNetwork(stream.optString("method",stream.optString("network","tcp"))),security=stream.optString("security","none");
        if(stream.has("method")&&stream.has("network"))require(network.equals(normalizeNetwork(stream.optString("network"))));
        stream.remove("method");stream.put("network",network).put("security",security);
        require(Arrays.asList("tcp","xhttp","ws","grpc","hysteria").contains(network));
        require(Arrays.asList("none","tls","reality").contains(security));
        if("reality".equals(security))require(Arrays.asList("tcp","xhttp","grpc").contains(network));
        if(!"hysteria".equals(protocol))require(!"hysteria".equals(network));
        if("vless".equals(protocol)||"vmess".equals(protocol)){
            UUID.fromString(settings.getString("id"));
            if("vless".equals(protocol)){if(!settings.has("encryption"))settings.put("encryption","none");}
            else {require(settings.optInt("alterId",0)==0);require(Arrays.asList("auto","aes-128-gcm","chacha20-poly1305").contains(settings.optString("security","auto")));}
        } else if("trojan".equals(protocol)){
            require(!settings.optString("password").isEmpty()&&!"none".equals(security));
        } else if("shadowsocks".equals(protocol)){
            require(!settings.optString("password").isEmpty()&&Arrays.asList("aes-128-gcm","aes-256-gcm","chacha20-ietf-poly1305","chacha20-poly1305","xchacha20-ietf-poly1305","xchacha20-poly1305","2022-blake3-aes-128-gcm","2022-blake3-aes-256-gcm","2022-blake3-chacha20-poly1305").contains(settings.optString("method")));
            require("tcp".equals(network));
        } else {
            require(settings.optInt("version")==2&&"hysteria".equals(network)&&"tls".equals(security));
            require(!stream.getJSONObject("hysteriaSettings").optString("auth").isEmpty());
        }
        JSONObject tls=stream.optJSONObject("tlsSettings");
        if("tls".equals(security)) {
            if(tls==null){tls=new JSONObject();stream.put("tlsSettings",tls);}
            require(!yes(tls.optString("allowInsecure","0")));
            if(tls.optString("serverName").isEmpty())tls.put("serverName",host);
        }
        if("reality".equals(security)) {
            JSONObject r=stream.getJSONObject("realitySettings");
            if(!r.has("password")&&r.has("publicKey")){r.put("password",r.getString("publicKey"));r.remove("publicKey");}
            require(!r.optString("password").isEmpty()&&!r.optString("serverName").isEmpty());
        }
        // Never import routing, arbitrary inbounds or other outbound protocols.
        require(!stream.has("address")&&!stream.has("port"));
        if(o.has("proxySettings"))throw new IllegalArgumentException("Chained outbound not supported");
        JSONObject sockopt=stream.optJSONObject("sockopt");
        if(sockopt!=null&&sockopt.has("dialerProxy")) throw new IllegalArgumentException("Chained outbound not supported");
        if(name==null||name.trim().isEmpty())name=o.optString("tag",host);
        if(name.isEmpty())name=host;
        String label="hysteria".equals(protocol)?"Hysteria2":"shadowsocks".equals(protocol)?"Shadowsocks":"trojan".equals(protocol)?"Trojan":"vmess".equals(protocol)?"VMess":"VLESS";
        return new Profile(name.replaceAll("[\\r\\n]"," ").substring(0,Math.min(name.length(),120)),
            label+" / "+network.toUpperCase(Locale.ROOT)+" / "+security.toUpperCase(Locale.ROOT),o);
    }
}
