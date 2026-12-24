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
                if(!"vless".equals(protocol)&&!"hysteria".equals(protocol))continue;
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
    private static Profile parseUri(String text) throws Exception {
        Uri uri=Uri.parse(text);
        String scheme=uri.getScheme(),host=uri.getHost();
        int port=uri.getPort();
        require(host!=null&&!host.isEmpty()&&port>0&&port<=65535);
        String user=uri.getUserInfo();
        require(user!=null&&!user.isEmpty());
        JSONObject out=new JSONObject(), settings=new JSONObject(), stream=new JSONObject();
        settings.put("address",host).put("port",port);
        if("vless".equalsIgnoreCase(scheme)) {
            require(!yes(q(uri,"allowInsecure","0"))&&!yes(q(uri,"insecure","0")));
            UUID.fromString(user);
            String type=q(uri,"type","tcp"),security=q(uri,"security","none");
            if("raw".equals(type))type="tcp";
            require(Arrays.asList("tcp","xhttp").contains(type));
            require(Arrays.asList("none","tls","reality").contains(security));
            out.put("protocol","vless");
            settings.put("id",user).put("encryption",q(uri,"encryption","none"));
            String flow=q(uri,"flow","");
            if(!flow.isEmpty())settings.put("flow",flow);
            stream.put("network",type).put("security",security);
            if("xhttp".equals(type)) {
                JSONObject x=new JSONObject().put("path",q(uri,"path","/")).put("mode",q(uri,"mode","auto"));
                String h=q(uri,"host","");
                if(!h.isEmpty())x.put("host",h);
                String extra=q(uri,"extra","");
                if(!extra.isEmpty())x.put("extra",new JSONObject(extra));
                stream.put("xhttpSettings",x);
            } else require("none".equals(q(uri,"headerType","none")));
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
        require("vless".equals(protocol)||"hysteria".equals(protocol));
        JSONObject settings=o.getJSONObject("settings");
        if("vless".equals(protocol)&&settings.has("vnext")) {
            JSONArray next=settings.getJSONArray("vnext");
            require(next.length()==1);
            JSONObject server=next.getJSONObject(0);
            JSONArray users=server.getJSONArray("users");
            require(users.length()==1);
            JSONObject flat=new JSONObject(users.getJSONObject(0).toString());
            flat.put("address",server.getString("address")).put("port",server.getInt("port"));
            o.put("settings",flat); settings=flat;
        }
        String host=settings.optString("address");
        int port=settings.optInt("port",-1);
        require(!host.isEmpty()&&port>0&&port<=65535);
        JSONObject stream=o.optJSONObject("streamSettings");
        if(stream==null){stream=new JSONObject().put("network","tcp").put("security","none");o.put("streamSettings",stream);}
        String network=stream.optString("network","tcp"),security=stream.optString("security","none");
        if("raw".equals(network)){network="tcp";stream.put("network",network);}
        require(Arrays.asList("tcp","xhttp","hysteria").contains(network));
        require(Arrays.asList("none","tls","reality").contains(security));
        if("vless".equals(protocol)){
            require(!"hysteria".equals(network));
            UUID.fromString(settings.getString("id"));
            if(!settings.has("encryption"))settings.put("encryption","none");
        } else {
            require(settings.optInt("version")==2&&"hysteria".equals(network)&&"tls".equals(security));
            require(!stream.getJSONObject("hysteriaSettings").optString("auth").isEmpty());
        }
        JSONObject tls=stream.optJSONObject("tlsSettings");
        if("tls".equals(security)) {
            if(tls==null){tls=new JSONObject();stream.put("tlsSettings",tls);}
            require(!tls.optBoolean("allowInsecure",false));
            if(tls.optString("serverName").isEmpty())tls.put("serverName",host);
        }
        if("reality".equals(security)) {
            JSONObject r=stream.getJSONObject("realitySettings");
            if(!r.has("password")&&r.has("publicKey")){r.put("password",r.getString("publicKey"));r.remove("publicKey");}
            require(!r.optString("password").isEmpty()&&!r.optString("serverName").isEmpty());
        }
        // Never import routing, arbitrary inbounds or other outbound protocols.
        if(o.has("proxySettings"))throw new IllegalArgumentException("Chained outbound not supported");
        JSONObject sockopt=stream.optJSONObject("sockopt");
        if(sockopt!=null&&sockopt.has("dialerProxy")) throw new IllegalArgumentException("Chained outbound not supported");
        if(name==null||name.trim().isEmpty())name=o.optString("tag",host);
        if(name.isEmpty())name=host;
        return new Profile(name.replaceAll("[\\r\\n]"," ").substring(0,Math.min(name.length(),120)),
            ("hysteria".equals(protocol)?"Hysteria2":"VLESS")+" / "+network.toUpperCase(Locale.ROOT)+" / "+security.toUpperCase(Locale.ROOT),o);
    }
}
