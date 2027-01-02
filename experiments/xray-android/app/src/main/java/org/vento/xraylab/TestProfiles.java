package org.vento.xraylab;

import android.net.Uri;
import android.util.Base64;
import org.json.*;
import java.util.*;
import java.nio.charset.StandardCharsets;

final class TestProfiles {
    static final int MAX_ROWS=6000, MAX_INPUT=4_000_000;
    static final class Profile {
        final String name, description, providerDescription;
        final JSONObject outbound;
        final JSONArray dependencies;
        final JSONObject group;
        Profile(String name, String description, JSONObject outbound) {this(name,description,outbound,new JSONArray());}
        Profile(String name,String description,JSONObject outbound,JSONArray dependencies) {
            this(name,description,outbound,dependencies,null);
        }
        Profile(String name,String description,JSONObject outbound,JSONArray dependencies,JSONObject group){
            this(name,description,outbound,dependencies,group,"");
        }
        Profile(String name,String description,JSONObject outbound,JSONArray dependencies,JSONObject group,String providerDescription){
            this.name=name;this.description=description;this.outbound=outbound;this.dependencies=dependencies;this.group=group;
            this.providerDescription=safeDescription(providerDescription);
        }
        Profile publication(String publishedName,String publisherDescription){
            String safe=displayName(publishedName);
            return new Profile(safe.isEmpty()?name:safe,description,outbound,dependencies,group,
                publisherDescription.isEmpty()?providerDescription:publisherDescription);
        }
        JSONObject serialized()throws JSONException {
            if(group!=null)return group;
            if(dependencies.length()==0)return outbound;
            JSONArray all=new JSONArray().put(outbound);
            for(int i=0;i<dependencies.length();i++)all.put(dependencies.getJSONObject(i));
            return new JSONObject().put("ventoChainVersion",1).put("entryTag",outbound.getString("tag")).put("remarks",name).put("outbounds",all);
        }
        @Override public String toString(){ return name+"  ·  "+(providerDescription.isEmpty()?description:providerDescription+" · "+(group!=null?"JSON":description)); }
    }
    // A provider select group has one publication and several independently
    // validated choices. Until the user chooses, it has no runnable profile.
    static final class Selector {
        final String name,description;
        final List<String> names;
        final List<Profile> choices;
        final int defaultIndex;
        Selector(String name,String description,List<String> names,List<Profile> choices){
            this(name,description,names,choices,-1);
        }
        Selector(String name,String description,List<String> names,List<Profile> choices,int defaultIndex){
            if(defaultIndex< -1||defaultIndex>=choices.size())throw new IllegalArgumentException("Invalid selector default");
            this.name=name;this.description=safeDescription(description);
            this.names=Collections.unmodifiableList(new ArrayList<>(names));
            this.choices=Collections.unmodifiableList(new ArrayList<>(choices));
            this.defaultIndex=defaultIndex;
        }
        JSONObject serialized()throws JSONException{
            JSONArray members=new JSONArray();for(int i=0;i<names.size();i++)members.put(new JSONObject().put("name",names.get(i)).put("outbound",choices.get(i).outbound));
            JSONObject result=new JSONObject().put("name",name).put("description",description).put("members",members);
            if(defaultIndex>=0)result.put("default",names.get(defaultIndex));
            return result;
        }
        int matching(Row previous){
            if(previous==null||previous.selector==null||previous.memberIndex<0||!name.equals(previous.name))return -1;
            String selected=previous.selector.names.get(previous.memberIndex);
            for(int i=0;i<names.size();i++)if(selected.equals(names.get(i))){
                try{return TestSelection.same(previous.profile.serialized(),choices.get(i).serialized())?i:-1;}catch(JSONException invalid){return -1;}
            }
            return -1;
        }
    }
    static final class Row {
        final Profile profile;
        final Selector selector;
        final int memberIndex;
        final String choiceOrigin;
        final String name,protocol,reason,providerDescription;
        Row(Profile profile){this.profile=profile;selector=null;memberIndex=-1;choiceOrigin="none";name=profile.name;protocol=profile.group!=null?"GROUP":kind(profile.outbound.optString("protocol"));reason="";providerDescription=profile.providerDescription;}
        Row(Selector selector,int memberIndex){this(selector,memberIndex,memberIndex<0?"none":"user");}
        Row(Selector selector,int memberIndex,String choiceOrigin){
            if(memberIndex<-1||memberIndex>=selector.choices.size()||
                !(("none".equals(choiceOrigin)||"pending".equals(choiceOrigin))&&memberIndex<0||
                  "user".equals(choiceOrigin)&&memberIndex>=0||
                  "default".equals(choiceOrigin)&&memberIndex>=0&&memberIndex==selector.defaultIndex))
                throw new IllegalArgumentException("Invalid selector choice or origin");
            this.selector=selector;this.memberIndex=memberIndex;this.choiceOrigin=choiceOrigin;
            profile=memberIndex<0?null:selector.choices.get(memberIndex);
            name=selector.name;protocol="GROUP";reason=profile==null?"SELECT_CHOICE_REQUIRED":"";providerDescription=selector.description;
        }
        Row(String name,String protocol,String reason){this(name,protocol,reason,"");}
        Row(String name,String protocol,String reason,String publisherDescription){this(name,protocol,reason,publisherDescription,"none");}
        Row(String name,String protocol,String reason,String publisherDescription,String origin){
            if(!"none".equals(origin)&&!("pending".equals(origin)&&"GROUP".equals(protocol)&&!displayName(name).isEmpty()))
                throw new IllegalArgumentException("Invalid retired selector origin");
            this.profile=null;selector=null;memberIndex=-1;choiceOrigin=origin;this.name=displayName(name);this.protocol=protocol;this.reason=reason;this.providerDescription=safeDescription(publisherDescription);
        }
        boolean explicitOrPending(){return "user".equals(choiceOrigin)||"pending".equals(choiceOrigin);}
        @Override public String toString(){return profile!=null?profile.toString():(name.isEmpty()?"Запись без названия":name)+"  ·  "+(providerDescription.isEmpty()?"":providerDescription+" · ")+protocol+" · "+reasonLabel(reason);}
    }
    private static String displayName(String name){
        if(name==null)return "";
        String safe=name.replaceAll("[\\p{Cntrl}]"," ").trim();
        if(safe.contains("://"))return "";
        return safe.substring(0,Math.min(safe.length(),512));
    }
    private static String safeDescription(String value){
        if(value==null)return "";
        String safe=value.replaceAll("[\\p{Cntrl}]"," ").trim().replaceAll("(?i)[a-z][a-z0-9+.-]*://\\S+","[ссылка]");
        return safe.substring(0,Math.min(safe.length(),512));
    }
    private static String jsonDescription(JSONObject o){
        if(o==null)return "";
        for(String field:new String[]{"serverDescription","server_description","description","subtitle"}){
            Object item=o.opt(field);if(!(item instanceof String))continue;
            String value=(String)item;
            if(!value.trim().isEmpty())return safeDescription(value);
        }
        return "";
    }
    private static String uriDescription(String line){
        try{
            Uri u=Uri.parse(line);
            String raw=u.getEncodedFragment();
            if(raw!=null){
                java.util.regex.Matcher m=java.util.regex.Pattern.compile("(?i)[?&]serverDescription=([^&]*)").matcher(raw);
                if(m.find())return safeDescription(Uri.decode(m.group(1)));
            }
            return safeDescription(alias(u,"","serverDescription","server_description","description","subtitle"));
        }catch(Exception e){return "";}
    }
    static String reasonLabel(String reason){
        switch(reason){
            case "PROTOCOL":return "Протокол пока не поддерживается";
            case "JSON_SCHEMA":case "GROUP_BALANCER":case "ROUTING_UNSUPPORTED":return "Формат или группа пока не поддерживается";
            case "SELECT_CHOICE_REQUIRED":return "Выберите сервер группы";
            case "CLASH_GROUP":return "Группа пока не поддерживается";
            case "CLASH_EXTERNAL_PROVIDER":return "Внешний список не загружен";
            case "CLASH_EXTRA":return "Параметры Clash/Mihomo пока не поддерживаются";
            case "TRANSPORT":return "Транспорт пока не поддерживается";
            case "REALITY_KEY":return "Нет ключа REALITY";
            case "REALITY_SNI":return "Нет имени сервера REALITY";
            case "ENDPOINT":return "Некорректный адрес или порт";
            case "CREDENTIAL":case "CREDENTIAL_ID":return "Некорректные данные доступа";
            case "INSECURE_TLS":return "Небезопасный TLS";
            case "CHAIN_REFERENCE":return "Не хватает звена цепочки";
            case "CHAIN_LEGACY_LAYER":return "Устаревший тип цепочки";
            case "CHAIN_CYCLE":return "Цикл в цепочке";
            case "MALFORMED":return "Некорректная запись";
            default:return "Не поддерживается ("+reason+")";
        }
    }
    private static String jsonName(JSONObject obj){
        if(obj==null)return "";
        String n=title(obj);return n.isEmpty()?obj.optString("tag",""):n;
    }
    private static String uriName(String line){
        try{
            if(line.regionMatches(true,0,"vmess://",0,8))return new JSONObject(decode64(line.substring(8))).optString("ps","");
            return providerName(Uri.parse(line));
        }catch(Exception e){return "";}
    }
    static final class Result {
        final ArrayList<Profile> profiles=new ArrayList<>();
        final ArrayList<Row> rows=new ArrayList<>();
        // A newly parsed single exact choice is initially usable like the old fixed
        // row. This transient identity map is not public or serialized; it allows
        // refresh to recognize the one exact surviving member of a prior selector.
        final IdentityHashMap<Row,Selector> singleSelectorProof=new IdentityHashMap<>();
        void acceptFixedSelector(Selector selector){
            if(full())return;
            if(selector.names.size()!=1)throw new IllegalArgumentException("Invalid fixed selector");
            Profile profile=selector.choices.get(0);Row row=new Row(profile);
            profiles.add(profile);rows.add(row);singleSelectorProof.put(row,selector);
        }
        boolean full(){if(rows.size()<MAX_ROWS)return false;capped=true;return true;}
        void accept(Profile profile){if(full())return;profiles.add(profile);rows.add(new Row(profile));}
        void acceptSelector(Selector selector,int choice){acceptSelector(selector,choice,choice<0?"none":"user");}
        void acceptSelector(Selector selector,int choice,String origin){
            if(full())return;Row row=new Row(selector,choice,origin);rows.add(row);selectorMembers+=selector.names.size();
            if(row.profile!=null)profiles.add(row.profile);
        }
        void acceptPublishedSelector(Selector selector){
            acceptSelector(selector,selector.defaultIndex,selector.defaultIndex<0?"none":"default");
        }
        int selectableInventory(){int count=profiles.size();for(Row row:rows)if(row.selector!=null&&row.profile==null)count++;return count;}
        int pendingChoices(){int count=0;for(Row row:rows)if(row.selector!=null&&row.profile==null)count++;return count;}
        Result withChoice(int row,int choice){
            if(row<0||row>=rows.size()||rows.get(row).selector==null)throw new IllegalArgumentException("Selector missing");
            Result next=new Result();
            for(int i=0;i<rows.size();i++){
                Row old=rows.get(i),entry=i==row?new Row(old.selector,choice,choice<0?"pending":"user"):old;
                next.rows.add(entry);if(entry.profile!=null)next.profiles.add(entry.profile);
            }
            next.copyMetadata(this);next.selectorMembers=selectorMembers;
            for(Row entry:next.rows){Selector proof=singleSelectorProof.get(entry);if(proof!=null)next.singleSelectorProof.put(entry,proof);}
            return next;
        }
        private void copyMetadata(Result source){
            skipped=source.skipped;ignored=source.ignored;capped=source.capped;format=source.format;
            rejected.putAll(source.rejected);resolvedProviderNames.addAll(source.resolvedProviderNames);
            nestedExactLeafNames.addAll(source.nestedExactLeafNames);
        }
        Result preserveChoices(Result previous){
            if(previous==null)return this;
            Map<String,Row> oldChoices=new HashMap<>();Map<String,Integer> priorCounts=new HashMap<>(),incomingCounts=new HashMap<>();
            for(Row r:previous.rows)if(previous.groupRow(r)&&!r.name.isEmpty()){
                priorCounts.merge(r.name,1,Integer::sum);
                if(r.explicitOrPending())oldChoices.putIfAbsent(r.name,r);
            }
            if(oldChoices.isEmpty())return this;
            for(Row r:rows)if(groupRow(r)&&!r.name.isEmpty())incomingCounts.merge(r.name,1,Integer::sum);
            Result next=new Result();next.copyMetadata(this);boolean changed=false;
            int extraBudget=MAX_ROWS-selectorMembers;
            for(Row row:rows){
                Row old=groupRow(row)?oldChoices.get(row.name):null;
                Selector single=singleSelectorProof.get(row);
                if(old!=null){
                    boolean unique=priorCounts.getOrDefault(row.name,0)==1&&incomingCounts.getOrDefault(row.name,0)==1;
                    Selector candidate=row.selector!=null?row.selector:single;
                    if(unique&&candidate!=null&&(row.selector!=null||extraBudget>=candidate.names.size())){
                        if(row.selector==null)extraBudget-=candidate.names.size();
                        int matched=candidate.matching(old);
                        String origin=matched>=0?"user":"pending";
                        if(row.selector==null||matched!=row.memberIndex||!origin.equals(row.choiceOrigin)){row=new Row(candidate,matched,origin);changed=true;}
                    }else if(!"pending".equals(row.choiceOrigin)||row.profile!=null||row.selector!=null){
                        // No proven candidate (unavailable, ambiguous, or unsupported).
                        // Keep only the pending source-local name, never the old credentials
                        // or a runnable row with the same label. Explicit re-selection is
                        // required after a future publication supplies exact candidates.
                        String reason=row.profile==null&&row.selector==null?row.reason:"SELECT_CHOICE_REQUIRED";
                        if(row.profile!=null||row.selector!=null){
                            next.skipped++;next.rejected.merge("GROUP_"+reason,1,Integer::sum);
                        }
                        row=new Row(row.name,"GROUP",reason,row.providerDescription,"pending");changed=true;
                    }
                }
                next.rows.add(row);if(row.profile!=null)next.profiles.add(row.profile);
                if(row.selector!=null)next.selectorMembers+=row.selector.names.size();
                else if(single!=null&&row.profile!=null)next.singleSelectorProof.put(row,single);
            }
            return changed?next:this;
        }
        int namedRows(){int count=0;for(Row row:rows)if(!row.name.isEmpty())count++;return count;}
        boolean containsNamedRows(){return namedRows()>0;}
        // Only a completely resolved source in this incoming response may
        // retire its old external-provider placeholder. Ordinary group
        // identities with the same label remain protected.
        final Set<String> resolvedProviderNames=new HashSet<>();
        // Transient proof of a name in a complete fetched leaf. Never decoded
        // from the public input or stored as a substitute for revalidation.
        final Set<String> nestedExactLeafNames=new HashSet<>();
        private boolean groupRow(Row row){return "GROUP".equals(row.protocol)||singleSelectorProof.containsKey(row);}
        Map<String,Integer> logicalLabels(){return logicalLabels(Collections.emptySet());}
        Map<String,Integer> logicalLabels(Set<String> resolved){
            Map<String,Integer> names=new LinkedHashMap<>();
            for(Row r:rows)if(groupRow(r)&&!r.name.isEmpty()
                &&!("CLASH_EXTERNAL_PROVIDER".equals(r.reason)&&resolved.contains(r.name)))names.merge(r.name,1,Integer::sum);
            return names;
        }
        boolean losesLogicalRows(Result previous){
            Map<String,Integer> now=logicalLabels(Collections.emptySet());
            for(Map.Entry<String,Integer> entry:previous.logicalLabels(resolvedProviderNames).entrySet())
                if(now.getOrDefault(entry.getKey(),0)<entry.getValue())return true;
            return false;
        }
        boolean preferredOver(Result previous){
            if(losesLogicalRows(previous))return false;
            if(previous.losesLogicalRows(this)&&rows.size()>=previous.rows.size())return true;
            return selectableInventory()>previous.selectableInventory()||
                (selectableInventory()==previous.selectableInventory()&&rows.size()>previous.rows.size()&&namedRows()>previous.namedRows());
        }
        int skipped, ignored, selectorMembers;
        boolean capped;
        String format="TEXT";
        final TreeMap<String,Integer> rejected=new TreeMap<>();
        void skip(String protocol,String reason){skip(protocol,reason,"");}
        void skip(String protocol,String reason,String name){skip(protocol,reason,name,"");}
        void skip(String protocol,String reason,String name,String description){
            if(full())return;
            skipped++;
            rows.add(new Row(name,kind(protocol),reason,description));
            String key=kind(protocol)+"_"+reason;
            rejected.put(key,rejected.getOrDefault(key,0)+1);
        }
        String report(){
            StringBuilder b=new StringBuilder("format="+format+" accepted="+profiles.size()+" skipped="+skipped+" ignored="+ignored+" capped="+(capped?1:0));
            for(Map.Entry<String,Integer> e:rejected.entrySet())b.append(" ").append(e.getKey()).append("=").append(e.getValue());
            return b.toString();
        }
    }
    // Never log arbitrary provider labels, URI schemes, exception messages or JSON values.
    private static String kind(String p){
        if(p==null)return "UNKNOWN";
        switch(p.toLowerCase(Locale.ROOT)){
            case "vless":return "VLESS";
            case "vmess":return "VMESS";
            case "trojan":return "TROJAN";
            case "ss":case "shadowsocks":return "SS";
            case "hy2":case "hysteria2":case "hysteria":return "HYSTERIA";
            case "tuic":return "TUIC";
            case "wireguard":case "wg":return "WIREGUARD";
            case "amneziawg":case "awg":return "AMNEZIAWG";
            case "ssh":return "SSH";
            case "socks":case "socks5":return "SOCKS";
            case "http":case "https":case "https-proxy":return "HTTP";
            case "selector":case "urltest":case "group":return "GROUP";
            default:return "UNKNOWN";
        }
    }
    private static String scheme(String line){
        int i=line.indexOf("://");
        return i>0&&i<32?line.substring(0,i):"";
    }
    private static String reason(Exception e){
        return e instanceof Rejected?((Rejected)e).reason:"MALFORMED";
    }
    private static final class Rejected extends IllegalArgumentException {
        final String reason;
        Rejected(String reason){super("Unsupported or incomplete profile");this.reason=reason;}
    }
    static Result parse(String input) throws Exception {
        Result result=new Result();
        if(input==null || input.length()>MAX_INPUT) throw new IllegalArgumentException("Invalid input size");
        String raw=input.trim();if(raw.startsWith("\uFEFF"))raw=raw.substring(1);
        // The extra strict proof is needed only for a provider publication.
        // Do not repeatedly parse ordinary JSON or large URI lists.
        boolean maybeInline=raw.contains("proxy-providers");
        if(raw.startsWith("{")||raw.startsWith("["))maybeInline|=raw.contains("\\u");
        else if(!maybeInline&&!raw.contains("://")&&!looksLikeClash(raw)){
            try{String decoded=decode64(raw);maybeInline=decoded.contains("proxy-providers")||decoded.contains("\\u");}
            catch(IllegalArgumentException notEncoded){/* Legacy parser handles input. */}
        }
        if(maybeInline)try{
            NestedClashPlan plan=nestedClashPlan(input);
            if(plan!=null&&plan.sources.isEmpty())return plan.resolve(Collections.emptyMap());
        }catch(Exception unsupportedInline){/* Preserve existing inventory parsing; never execute unresolved providers. */}
        if(looksLikeWgConf(raw))inventoryWgConf(raw,result,0);
        else if(looksLikeClash(raw))parseClashYaml(raw,result,0);
        else parseText(clean(input),result,0);
        return result;
    }
    private static boolean externalRouting(String value){
        String lower=value.toLowerCase(Locale.ROOT);
        // Provider commands are metadata, never executable configuration or server rows.
        for(String prefix:Arrays.asList("://","incy://","happ://")){
            for(String command:Arrays.asList("autorouting/","routing/","onadd/")){
                if(lower.startsWith(prefix+command))return true;
            }
        }
        return false;
    }
    private static boolean looksLikeWgConf(String value){
        for(String line:value.split("\\r?\\n")){
            String row=line.trim();
            if(row.isEmpty()||row.startsWith("#")||row.startsWith(";"))continue;
            return "[Interface]".equalsIgnoreCase(row)||"[Device]".equalsIgnoreCase(row);
        }
        return false;
    }
    private static void inventoryWgConf(String value,Result result,int depth){
        boolean awg=false;
        String name="";
        for(String line:value.split("\\r?\\n")){
            String row=line.trim();
            if(row.regionMatches(true,0,"#Name=",0,6)||row.regionMatches(true,0,"# Name=",0,7)){
                if(name.isEmpty())name=row.substring(row.indexOf('=')+1).trim();
                continue;
            }
            if(row.startsWith("#")||row.startsWith(";"))continue;
            if("[Device]".equalsIgnoreCase(row)){awg=true;continue;}
            int equals=row.indexOf('=');
            if(equals>0){
                String key=row.substring(0,equals).trim().toLowerCase(Locale.ROOT);
                if(key.matches("(jc|jmin|jmax|s[1-4]|h[1-4]|i[1-5]|hpk|headerprotectionkey)"))awg=true;
            }
        }
        result.format=depth>0?"BASE64_WG_CONF":"WG_CONF";
        result.skip(awg?"amneziawg":"wireguard","PROTOCOL",name);
    }
    private static void inventoryAwgEnvelope(JSONObject obj,Result result){
        JSONArray servers=obj.optJSONArray("servers");
        if(servers==null||servers.length()==0){result.skip("amneziawg","MALFORMED",jsonName(obj),jsonDescription(obj));return;}
        boolean versionKnown=obj.optInt("version",-1)==1;
        for(int i=0;i<servers.length()&&!result.full();i++){
            JSONObject row=servers.optJSONObject(i);
            String name=jsonName(row);
            Object config=row==null?null:row.opt("config");
            boolean represented=versionKnown&&config instanceof String&&!((String)config).isEmpty();
            // The Xray experiment has no AmneziaWG engine. Inventory only,
            // never save the config or pretend it is ordinary WireGuard.
            result.skip("amneziawg",represented?"PROTOCOL":"MALFORMED",name,jsonDescription(row));
        }
    }
    private static String clean(String input){
        String text=input.trim();
        if(text.startsWith("\uFEFF"))text=text.substring(1).trim();
        if(text.startsWith("{")||text.startsWith("["))return text;
        StringBuilder b=new StringBuilder();
        for(String line:text.split("\\r?\\n")){
            String row=line.trim();
            if(row.isEmpty()||row.startsWith("#")||row.startsWith(";")||row.startsWith("//"))continue;
            if(b.length()>0)b.append('\n');b.append(row);
        }
        return b.toString();
    }
    private static void parseText(String input,Result result,int depth) throws Exception {
        if(input.isEmpty() || depth>2) return;
        if(input.startsWith("{") || input.startsWith("[")) {
            result.format=depth>0?"BASE64_JSON":"JSON";
            Object root=new JSONTokener(input).nextValue();
            parseJson(root,result,0);
            return;
        }
        if(!input.contains("://")) {
            try {
                String raw=decode64(input).trim();if(raw.startsWith("\uFEFF"))raw=raw.substring(1);
                if(looksLikeWgConf(raw)){inventoryWgConf(raw,result,depth+1);return;}
                if(looksLikeClash(raw)){parseClashYaml(raw,result,depth+1);return;}
                String decoded=clean(raw);
                if(decoded.contains("://")||decoded.startsWith("{")||decoded.startsWith("[")){result.format="BASE64_TEXT";parseText(decoded,result,depth+1);return;}
                // One additional Base64 envelope is legitimate when a provider
                // wraps an encoded list in display comments and encodes again.
                // Require a recognized terminal catalog; do not recurse through
                // arbitrary text or discard malformed provider rows.
                if(depth==0&&!decoded.isEmpty()&&!decoded.equals(input)){
                    try{
                        String terminal=decode64(decoded).trim();
                        if(terminal.startsWith("\uFEFF"))terminal=terminal.substring(1);
                        String terminalText=clean(terminal);
                        if(looksLikeWgConf(terminal)||looksLikeClash(terminal)||terminalText.contains("://")||terminalText.startsWith("{")||terminalText.startsWith("[")){
                            result.format="BASE64_TEXT";parseText(decoded,result,depth+1);return;
                        }
                    }catch(IllegalArgumentException notEnvelope){/* Keep original inventory behavior. */}
                }
            }catch(IllegalArgumentException ignored){}
        }
        for(String line:input.split("\\r?\\n")) {
            line=line.trim();
            if(line.isEmpty()) continue;
            if(externalRouting(line)){result.ignored++;continue;}
            if(result.full())break;
            try { result.accept(parseUri(line).publication("",uriDescription(line))); }
            catch(Exception e){result.skip(scheme(line),reason(e),uriName(line),uriDescription(line));}
        }
    }
    private static boolean looksLikeClash(String text){
        return java.util.regex.Pattern.compile("(?m)^(?:proxies|proxy-groups|proxy-providers)\\s*:").matcher(text).find();
    }
    private static void parseClashYaml(String text,Result result,int depth)throws Exception{
        result.format=depth>0?"BASE64_YAML":"YAML";
        parseClashSections(clashRoot(text),result);
    }
    private static JSONObject clashRoot(String text)throws Exception{
        require(text.length()<=MAX_INPUT,"YAML_SIZE");
        org.yaml.snakeyaml.LoaderOptions options=new org.yaml.snakeyaml.LoaderOptions();
        options.setAllowDuplicateKeys(false);options.setAllowRecursiveKeys(false);
        options.setMaxAliasesForCollections(0);options.setNestingDepthLimit(24);options.setCodePointLimit(MAX_INPUT);
        Object root=new org.yaml.snakeyaml.Yaml(new org.yaml.snakeyaml.constructor.SafeConstructor(options)).load(text);
        require(root instanceof Map,"YAML_SCHEMA");
        // Only local proxy sections are materialized. Routing, scripts and
        // arbitrary root configuration are never executed.
        JSONObject sections=new JSONObject();
        for(Map.Entry<?,?> entry:((Map<?,?>)root).entrySet()){
            Object key=entry.getKey();
            if("proxies".equals(key)||"proxy-groups".equals(key)||"proxy-providers".equals(key))
                sections.put((String)key,clashJson(entry.getValue(),0));
        }
        return sections;
    }
    private static Object clashJson(Object value,int depth)throws Exception{
        require(depth<=24,"YAML_NESTING");
        if(value==null)return JSONObject.NULL;
        if(value instanceof String||value instanceof Boolean||value instanceof Number)return value;
        if(value instanceof Map){
            JSONObject obj=new JSONObject();
            for(Map.Entry<?,?> entry:((Map<?,?>)value).entrySet()){
                require(entry.getKey() instanceof String,"YAML_KEY");
                obj.put((String)entry.getKey(),clashJson(entry.getValue(),depth+1));
            }
            return obj;
        }
        if(value instanceof List){
            JSONArray arr=new JSONArray();
            for(Object item:(List<?>)value)arr.put(clashJson(item,depth+1));
            return arr;
        }
        throw new Rejected("YAML_VALUE");
    }
    private static boolean clashContainer(JSONObject obj){
        if(obj.has("proxy-groups")||obj.has("proxy-providers"))return true;
        JSONArray list=obj.optJSONArray("proxies");JSONObject first=list==null?null:list.optJSONObject(0);
        return first!=null&&first.has("server")&&first.has("port")&&!first.has("server_port");
    }
    // Clash publishes named proxies and named groups in the same name namespace.
    // Index the complete bounded document before iterating its original row order.
    // A duplicate, group reference, built-in direct/reject or missing target cannot
    // be silently substituted. Multi-member select and health-based policies
    // require explicit selection/health support and remain unavailable.
    private static final class ClashSelectIndex {
        final Map<String,JSONObject> leaves=new HashMap<>();
        final Map<String,Integer> names=new HashMap<>();
        final boolean complete;
        ClashSelectIndex(JSONObject document,Map<String,Result> resolved){
            JSONArray proxies=document.optJSONArray("proxies"),groups=document.optJSONArray("proxy-groups");
            JSONObject providers=document.optJSONObject("proxy-providers");
            long total=(proxies==null?0:proxies.length())+(long)(groups==null?0:groups.length());
            if(providers!=null){
                Iterator<String> keys=providers.keys();while(keys.hasNext()){
                    String key=keys.next();JSONObject provider=providers.optJSONObject(key);JSONArray payload=provider==null?null:provider.optJSONArray("payload");
                    if(resolved!=null&&resolved.containsKey(key))total+=resolved.get(key).rows.size();
                    else if(payload!=null)total+=payload.length();
                    if(total>MAX_ROWS)break;
                }
            }
            complete=total<=MAX_ROWS;if(!complete)return;
            if(proxies!=null)for(int i=0;i<proxies.length();i++)add(proxies.optJSONObject(i),true);
            if(groups!=null)for(int i=0;i<groups.length();i++)add(groups.optJSONObject(i),false);
            if(providers!=null){Iterator<String> keys=providers.keys();while(keys.hasNext()){
                String key=keys.next();JSONObject provider=providers.optJSONObject(key);JSONArray payload=provider==null?null:provider.optJSONArray("payload");
                if(resolved!=null&&resolved.containsKey(key)){
                    for(Row row:resolved.get(key).rows)if(!row.name.isEmpty())names.merge(row.name,1,Integer::sum);
                }else if(payload!=null)for(int i=0;i<payload.length();i++)add(payload.optJSONObject(i),false);
            }}
        }
        private void add(JSONObject row,boolean leaf){
            Object raw=row==null?null:row.opt("name");if(!(raw instanceof String))return;
            String name=(String)raw;if(name.isEmpty())return;
            names.merge(name,1,Integer::sum);if(leaf)leaves.putIfAbsent(name,row);
        }
        boolean unique(String name){return complete&&names.getOrDefault(name,0)==1;}
    }
    private static boolean safeSelectName(String name){
        return !name.isEmpty()&&name.equals(displayName(name))&&!Arrays.asList("DIRECT","REJECT","REJECT-DROP","PASS","COMPATIBLE","GLOBAL").contains(name.toUpperCase(Locale.ROOT));
    }
    private static Profile selectedClashMember(String groupName,String description,JSONObject validatedOutbound)throws Exception{
        JSONObject outbound=new JSONObject(validatedOutbound.toString()).put("tag","member-exact");
        JSONArray all=new JSONArray().put(outbound);
        JSONObject routing=new JSONObject().put("balancers",new JSONArray().put(new JSONObject().put("tag","select-exact").put("selector",new JSONArray().put("member-exact")).put("strategy",new JSONObject().put("type","roundRobin"))))
            .put("rules",new JSONArray().put(new JSONObject().put("type","field").put("network","tcp,udp").put("balancerTag","select-exact")));
        JSONObject canonical=new JSONObject().put("remarks",groupName).put("outbounds",all).put("routing",routing);
        return parseBalancerDocument(canonical,all,groupName).publication(groupName,description);
    }
    private static int exactSelectorDefault(JSONObject group,String field,List<String> names)throws Exception{
        if(!group.has(field))return -1;
        Object raw=group.opt(field);
        require(raw instanceof String&&safeSelectName((String)raw),"CLASH_GROUP");
        int found=names.indexOf((String)raw);
        require(found>=0&&found==names.lastIndexOf((String)raw),"CLASH_GROUP");
        return found;
    }
    private static Selector clashSelect(JSONObject group,ClashSelectIndex index)throws Exception{
        require(group!=null&&"select".equals(group.opt("type"))&&onlyKeys(group,"name","type","proxies","default-selected","description","subtitle","serverDescription","server_description"),"CLASH_GROUP");
        Object rawName=group.opt("name");JSONArray refs=group.optJSONArray("proxies");
        require(rawName instanceof String&&refs!=null&&refs.length()>0&&refs.length()<=32,"CLASH_GROUP");
        String name=(String)rawName,description=jsonDescription(group);
        require(safeSelectName(name)&&index.unique(name),"CLASH_GROUP");
        ArrayList<String> names=new ArrayList<>();ArrayList<Profile> choices=new ArrayList<>();Set<String> seen=new HashSet<>();
        for(int i=0;i<refs.length();i++){
            require(refs.opt(i) instanceof String,"CLASH_GROUP");String ref=refs.getString(i);
            require(safeSelectName(ref)&&index.unique(ref)&&!name.equals(ref)&&seen.add(ref),"CLASH_GROUP");
            JSONObject leaf=index.leaves.get(ref);require(leaf!=null,"CLASH_GROUP");
            Profile member=fromClash(leaf);require(member.group==null&&member.dependencies.length()==0,"CLASH_GROUP");
            names.add(ref);choices.add(selectedClashMember(name,description,member.outbound));
        }
        return new Selector(name,description,names,choices,exactSelectorDefault(group,"default-selected",names));
    }
    private static void appendNestedChoice(String groupName,String description,String ref,Profile member,
            ClashSelectIndex index,List<String> names,List<Profile> choices,Set<String> seen)throws Exception{
        require(safeSelectName(ref)&&index.unique(ref)&&!groupName.equals(ref)&&seen.add(ref)
            &&names.size()<32&&member!=null&&member.group==null&&member.dependencies.length()==0
            &&ref.equals(member.name),"CLASH_GROUP");
        names.add(ref);choices.add(selectedClashMember(groupName,description,member.outbound));
    }
    // A verified, policy-free remote publication may expose explicit manual
    // choices. Dynamic provider health, fallback and filtering are not inferred.
    private static Selector nestedClashSelect(JSONObject group,ClashSelectIndex index,JSONObject providers,
            Map<String,Result> resolved,boolean policyFree)throws Exception{
        require(policyFree&&resolved!=null&&providers!=null&&group!=null
            &&"select".equals(group.opt("type"))&&onlyKeys(group,"name","type","use","proxies","include-all-providers","default-selected","description","subtitle","serverDescription","server_description"),"CLASH_GROUP");
        Object rawName=group.opt("name");JSONArray uses=group.optJSONArray("use");
        if(group.has("include-all-providers"))require(group.opt("include-all-providers") instanceof Boolean,"CLASH_GROUP");
        if(Boolean.TRUE.equals(group.opt("include-all-providers"))){
            // Mihomo includes provider sets sorted by name, replacing explicit
            // use. Independent explicit proxy references are validated below.
            // Compare Unicode code points to match UTF-8 lexical ordering.
            ArrayList<String> ordered=new ArrayList<>();Iterator<String> keys=providers.keys();
            while(keys.hasNext())ordered.add(keys.next());
            ordered.sort((left,right)->{
                int a=0,b=0;
                while(a<left.length()&&b<right.length()){
                    int x=left.codePointAt(a),y=right.codePointAt(b);
                    if(x!=y)return Integer.compare(x,y);
                    a+=Character.charCount(x);b+=Character.charCount(y);
                }
                return Integer.compare(left.length()-a,right.length()-b);
            });
            uses=new JSONArray();for(String key:ordered)uses.put(key);
        }
        require(rawName instanceof String&&uses!=null&&uses.length()>0&&uses.length()<=16,"CLASH_GROUP");
        String name=(String)rawName,description=jsonDescription(group);
        require(safeSelectName(name)&&index.unique(name),"CLASH_GROUP");
        ArrayList<String> names=new ArrayList<>();ArrayList<Profile> choices=new ArrayList<>();
        Set<String> seen=new HashSet<>(),sources=new HashSet<>();
        if(group.has("proxies")){
            JSONArray refs=group.optJSONArray("proxies");
            require(refs!=null&&refs.length()<=32,"CLASH_GROUP");
            for(int i=0;i<refs.length();i++){
                require(refs.opt(i) instanceof String,"CLASH_GROUP");String ref=refs.getString(i);
                JSONObject leaf=index.leaves.get(ref);require(leaf!=null,"CLASH_GROUP");
                appendNestedChoice(name,description,ref,fromClash(leaf),index,names,choices,seen);
            }
        }
        for(int i=0;i<uses.length();i++){
            require(uses.opt(i) instanceof String,"CLASH_GROUP");String source=uses.getString(i);
            JSONObject provider=providers.optJSONObject(source);
            require(sources.add(source)&&provider!=null&&!provider.has("health-check"),"CLASH_GROUP");
            if(resolved.containsKey(source)){
                Result leaf=resolved.get(source);
                require(leaf.rows.size()>0&&leaf.rows.size()<=32,"CLASH_GROUP");
                for(Row row:leaf.rows){
                    require(row.selector==null&&leaf.nestedExactLeafNames.contains(row.name),"CLASH_GROUP");
                    appendNestedChoice(name,description,row.name,row.profile,index,names,choices,seen);
                }
            }else{
                JSONArray payload=provider.optJSONArray("payload");
                require("inline".equals(provider.optString("type"))&&payload!=null&&payload.length()>0&&payload.length()<=32,"CLASH_GROUP");
                for(int j=0;j<payload.length();j++){
                    JSONObject leaf=payload.optJSONObject(j);
                    require(leaf!=null&&leaf.opt("name") instanceof String,"CLASH_GROUP");
                    appendNestedChoice(name,description,leaf.getString("name"),fromClash(leaf),index,names,choices,seen);
                }
            }
        }
        require(!names.isEmpty(),"CLASH_GROUP");
        return new Selector(name,description,names,choices,exactSelectorDefault(group,"default-selected",names));
    }
    /** A simple sing-box final selector is a single publication. Only
     * independent, exactly represented VLESS TCP leaves are admitted here.
     * An explicit, exact default tag is preserved as a provider choice, not
     * a user choice. Missing defaults stay manual in this translation.
     * Full routing/DNS, nested groups and unsupported runtime semantics
     * are not translated or discarded. */
    private static Selector singBoxSelect(JSONObject document,JSONObject group,JSONArray all,String name,String description)throws Exception{
        require(singBoxRouteDocument(document),"JSON_SCHEMA");
        JSONObject route=document.getJSONObject("route");
        require(onlyKeys(route,"final")&&route.opt("final") instanceof String&&"selector".equals(group.opt("type")),"JSON_SCHEMA");
        require(onlyKeys(group,"type","tag","outbounds","default","remarks","name","display_name","ps","title","remark","displayName","description","subtitle","serverDescription","server_description")&&group.opt("tag") instanceof String,"JSON_SCHEMA");
        String tag=group.getString("tag");
        require(safeSelectName(name)&&safeSelectName(tag)&&tag.equals(route.getString("final")),"JSON_SCHEMA");
        JSONArray refs=group.getJSONArray("outbounds");
        require(refs.length()>0&&refs.length()<=32&&all.length()==refs.length()+1,"JSON_SCHEMA");
        HashMap<String,JSONObject> index=new HashMap<>();
        for(int i=0;i<all.length();i++){
            JSONObject row=all.getJSONObject(i);
            require(row.opt("tag") instanceof String,"JSON_SCHEMA");String ref=row.getString("tag");
            require(safeSelectName(ref)&&index.put(ref,row)==null,"JSON_SCHEMA");
        }
        ArrayList<String> names=new ArrayList<>();ArrayList<Profile> choices=new ArrayList<>();HashSet<String> seen=new HashSet<>();
        for(int i=0;i<refs.length();i++){
            require(refs.opt(i) instanceof String,"JSON_SCHEMA");String ref=refs.getString(i);
            require(!ref.equals(tag)&&!ref.equals(name)&&seen.add(ref),"JSON_SCHEMA");
            Profile member=singBoxExactVless(index.get(ref),ref);
            names.add(ref);choices.add(selectedClashMember(name,description,member.outbound));
        }
        return new Selector(name,description,names,choices,exactSelectorDefault(group,"default",names));
    }
    /** Route-free sing-box catalogs publish each named row independently.
     * Resolve only exact local tags and independently audited VLESS leaves;
     * a choice never falls through to another member or external provider. */
    private static final class SingBoxCatalogIndex{
        final HashMap<String,Integer> counts=new HashMap<>();
        final HashMap<String,JSONObject> byTag=new HashMap<>();
        final boolean complete;
        SingBoxCatalogIndex(JSONArray all){
            complete=all.length()<=MAX_ROWS;if(!complete)return;
            for(int i=0;i<all.length();i++){
                JSONObject row=all.optJSONObject(i);
                Object value=row==null?null:row.opt("tag");
                if(!(value instanceof String))continue;
                String exact=(String)value,normalized=displayName(exact);
                counts.merge(normalized,1,Integer::sum);
                if(exact.equals(normalized))byTag.put(exact,row);
            }
        }
        boolean unique(String tag){return complete&&counts.getOrDefault(tag,0)==1;}
    }
    private static Selector singBoxCatalogSelector(JSONObject group,SingBoxCatalogIndex index)throws Exception{
        require(group!=null&&"selector".equals(group.opt("type"))&&index.complete,"JSON_SCHEMA");
        require(onlyKeys(group,"type","tag","outbounds","default","remarks","name","display_name","ps","title","remark","displayName","description","subtitle","serverDescription","server_description")&&group.opt("tag") instanceof String,"JSON_SCHEMA");
        String tag=group.getString("tag"),name=jsonName(group),description=jsonDescription(group);
        require(safeSingBoxCatalogTag(tag)&&safeSelectName(name),"JSON_SCHEMA");
        JSONArray refs=group.getJSONArray("outbounds");
        require(refs.length()>0&&refs.length()<=32,"JSON_SCHEMA");
        require(index.unique(tag)&&index.byTag.get(tag)==group,"JSON_SCHEMA");
        ArrayList<String> names=new ArrayList<>();ArrayList<Profile> choices=new ArrayList<>();HashSet<String> seen=new HashSet<>();
        for(int i=0;i<refs.length();i++){
            Object raw=refs.opt(i);require(raw instanceof String,"JSON_SCHEMA");String ref=(String)raw;
            require(safeSingBoxCatalogTag(ref)&&!ref.equals(tag)&&!ref.equals(name)&&seen.add(ref)&&index.unique(ref),"JSON_SCHEMA");
            Profile member=singBoxExactVless(index.byTag.get(ref),ref);
            names.add(ref);choices.add(selectedClashMember(name,description,member.outbound));
        }
        return new Selector(name,description,names,choices,exactSelectorDefault(group,"default",names));
    }
    private static boolean safeSingBoxCatalogTag(String tag){
        return safeSelectName(tag)&&!Arrays.asList("BLOCK","DNS").contains(tag.toUpperCase(Locale.ROOT));
    }
    private static boolean singBoxRouteDocument(JSONObject document){
        return onlyKeys(document,"outbounds","route","remarks","name","display_name","ps","title","remark","displayName","description","subtitle","serverDescription","server_description");
    }
    private static Profile singBoxExactVless(JSONObject leaf,String ref)throws Exception{
        require(leaf!=null&&"vless".equals(leaf.opt("type"))&&onlyKeys(leaf,"type","tag","server","server_port","uuid","tls","remarks","name","display_name","ps","title","remark","displayName","description","subtitle","serverDescription","server_description"),"JSON_SCHEMA");
        // Preserve only the explicit raw TCP REALITY subset with one
        // authenticated peer and an explicitly selected Chrome fingerprint.
        // No Vision, custom packet encoding, transport, TLS trust override
        // or unrecognized behavior is inferred from a provider route.
        if(leaf.has("tls"))require(exactSingBoxReality(leaf.optJSONObject("tls")),"JSON_SCHEMA");
        require(leaf.opt("tag") instanceof String&&safeSelectName(ref)&&ref.equals(leaf.getString("tag")),"JSON_SCHEMA");
        Object port=leaf.opt("server_port");
        require(leaf.opt("server") instanceof String&&leaf.opt("uuid") instanceof String&&port instanceof Integer&&(Integer)port>0&&(Integer)port<=65535,"JSON_SCHEMA");
        require(leaf.getString("uuid").matches("(?i)[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"),"JSON_SCHEMA");
        Profile member=fromSingBox(leaf,ref);
        require(member.group==null&&member.dependencies.length()==0,"JSON_SCHEMA");
        return member;
    }
    private static boolean exactSingBoxReality(JSONObject tls){
        if(tls==null||!onlyKeys(tls,"enabled","server_name","insecure","utls","reality")||!Boolean.TRUE.equals(tls.opt("enabled"))
            ||(tls.has("insecure")&&!Boolean.FALSE.equals(tls.opt("insecure"))))return false;
        Object host=tls.opt("server_name");
        if(!(host instanceof String))return false;
        String sni=(String)host;
        if(sni.length()>253||!sni.contains(".")||!sni.matches("[A-Za-z0-9.-]+")||!sni.matches(".*[A-Za-z].*"))return false;
        for(String label:sni.split("\\.",-1))if(!label.matches("[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"))return false;
        JSONObject u=tls.optJSONObject("utls"),r=tls.optJSONObject("reality");
        if(u==null||!onlyKeys(u,"enabled","fingerprint")||!Boolean.TRUE.equals(u.opt("enabled"))||!"chrome".equals(u.opt("fingerprint"))
            ||r==null||!onlyKeys(r,"enabled","public_key","short_id")||!Boolean.TRUE.equals(r.opt("enabled")))return false;
        Object pub=r.opt("public_key"),sid=r.opt("short_id");
        if(!(pub instanceof String)||!(sid instanceof String)||!((String)pub).matches("[A-Za-z0-9_-]{43}")
            ||!((String)sid).matches("(?:[0-9a-fA-F]{2}){0,8}"))return false;
        try{
            int flags=Base64.URL_SAFE|Base64.NO_PADDING|Base64.NO_WRAP;
            byte[] decoded=Base64.decode((String)pub,flags);
            if(decoded.length!=32||!pub.equals(Base64.encodeToString(decoded,flags)))return false;
            for(byte b:decoded)if(b!=0)return true;
        }catch(IllegalArgumentException invalid){}
        return false;
    }
    /** A route-bearing document is one publication, not a catalog of its
     * internal outbounds. Only the exact one-leaf or exact selector case
     * can be translated; an unknown or malformed policy stays unavailable. */
    private static void parseSingBoxRoute(JSONObject doc,JSONArray outbounds,Result result)throws Exception{
        JSONObject route=doc.optJSONObject("route");
        Object rawFinal=route==null?null:route.opt("final");
        String finalTag=rawFinal instanceof String?(String)rawFinal:"";
        JSONObject target=null;int matches=0;
        if(!finalTag.isEmpty())for(int i=0;i<outbounds.length();i++){
            JSONObject row=outbounds.optJSONObject(i);
            if(row!=null&&finalTag.equals(row.opt("tag"))){target=row;matches++;}
        }
        // Metadata comes from the publication, not an arbitrary hidden leaf.
        String name=title(doc),subtitle=jsonDescription(doc);
        if(matches==1){
            if(name.isEmpty())name=jsonName(target);
            if(subtitle.isEmpty())subtitle=jsonDescription(target);
        }
        try{
            require(singBoxRouteDocument(doc)&&route!=null&&onlyKeys(route,"final")&&safeSelectName(finalTag)&&matches==1,"JSON_SCHEMA");
            if("selector".equals(target.opt("type"))){
                Selector selector=singBoxSelect(doc,target,outbounds,name,subtitle);
                require(result.selectorMembers+selector.names.size()<=MAX_ROWS,"JSON_SCHEMA");
                if(selector.names.size()==1)result.acceptFixedSelector(selector);
                else result.acceptPublishedSelector(selector);
            }else{
                require(outbounds.length()==1,"JSON_SCHEMA");
                result.accept(singBoxExactVless(target,finalTag).publication(name,subtitle));
            }
        }catch(Exception unsupported){result.skip("group","JSON_SCHEMA",name,subtitle);}
    }
    static Selector restoreSelector(JSONObject data)throws Exception{
        require(onlyKeys(data,"name","description","members","default")&&data.opt("name") instanceof String&&data.opt("description") instanceof String,"CLASH_GROUP");
        String name=data.getString("name"),description=data.getString("description");JSONArray members=data.getJSONArray("members");
        require(safeSelectName(name)&&members.length()>=1&&members.length()<=32,"CLASH_GROUP");
        ArrayList<String> names=new ArrayList<>();ArrayList<Profile> choices=new ArrayList<>();Set<String> seen=new HashSet<>();
        for(int i=0;i<members.length();i++){
            JSONObject row=members.getJSONObject(i);
            require(onlyKeys(row,"name","outbound")&&row.opt("name") instanceof String,"CLASH_GROUP");
            String ref=row.getString("name");require(safeSelectName(ref)&&!ref.equals(name)&&seen.add(ref),"CLASH_GROUP");
            // Outbound is revalidated by the same strict independent group path.
            choices.add(selectedClashMember(name,description,row.getJSONObject("outbound")));names.add(ref);
        }
        return new Selector(name,description,names,choices,exactSelectorDefault(data,"default",names));
    }
    private static void parseClashSections(JSONObject obj,Result result)throws Exception{
        parseClashSections(obj,result,null,false);
    }
    private static void parseClashSections(JSONObject obj,Result result,Map<String,Result> resolved,boolean policyFree)throws Exception{
        ClashSelectIndex index=new ClashSelectIndex(obj,resolved);
        if(resolved!=null)require(index.complete,"NESTED_PROVIDER_LIMIT");
        Iterator<String> keys=obj.keys();
        while(keys.hasNext()&&!result.full()){
            String key=keys.next();
            if("proxies".equals(key)){
                JSONArray proxies=obj.optJSONArray(key);require(proxies!=null,"YAML_SCHEMA");
                parseClashRows(proxies,result);
            }else if("proxy-groups".equals(key)){
                JSONArray groups=obj.optJSONArray(key);require(groups!=null,"YAML_SCHEMA");
                for(int i=0;i<groups.length()&&!result.full();i++){
                    JSONObject group=groups.optJSONObject(i);
                    try{
                        JSONArray refs=group==null?null:group.optJSONArray("proxies");
                        if(refs!=null&&refs.length()>1)require(result.selectorMembers+refs.length()<=MAX_ROWS,"CLASH_GROUP");
                        Selector selector=group!=null&&(group.has("use")||group.has("include-all-providers"))
                            ?nestedClashSelect(group,index,obj.optJSONObject("proxy-providers"),resolved,policyFree):clashSelect(group,index);
                        if(selector.names.size()>1)require(result.selectorMembers+selector.names.size()<=MAX_ROWS,"CLASH_GROUP");
                        if(selector.names.size()==1)result.acceptFixedSelector(selector);
                        else result.acceptPublishedSelector(selector);
                    }
                    catch(Exception rejected){result.skip("group","CLASH_GROUP",jsonName(group),jsonDescription(group));}
                }
            }else if("proxy-providers".equals(key)){
                JSONObject providers=obj.optJSONObject(key);require(providers!=null,"YAML_SCHEMA");
                Iterator<String> names=providers.keys();
                while(names.hasNext()&&!result.full()){
                    String name=names.next();JSONObject provider=providers.optJSONObject(name);
                    if(resolved!=null&&resolved.containsKey(name)){
                        Result leaf=resolved.get(name);
                        for(Row row:leaf.rows){
                            require(result.rows.size()<MAX_ROWS,"NESTED_PROVIDER_LIMIT");
                            if(row.profile!=null)result.accept(row.profile);
                            else result.rows.add(row);
                        }
                        result.skipped+=leaf.skipped;result.ignored+=leaf.ignored;
                        leaf.rejected.forEach((keyCount,count)->result.rejected.merge(keyCount,count,Integer::sum));
                    }else if(provider!=null&&"inline".equals(provider.optString("type"))&&provider.optJSONArray("payload")!=null){
                        parseClashRows(provider.getJSONArray("payload"),result);
                    }else result.skip("group","CLASH_EXTERNAL_PROVIDER",name);
                }
            }
        }
    }
    /** Immutable-by-construction plan from a complete, strictly parsed root.
     * Remote publications are kept out of the public JSON schema: a pasted
     * marker cannot impersonate a previously validated nested response. */
    static final class NestedClashPlan {
        private final JSONObject document;
        final Map<String,String> sources;
        final long minimumHours;
        private final String format;
        private final boolean policyFree;
        private NestedClashPlan(JSONObject document,Map<String,String> sources,long minimumHours,String format,boolean policyFree){
            this.document=document;this.sources=Collections.unmodifiableMap(new LinkedHashMap<>(sources));
            this.minimumHours=minimumHours;this.format=format;this.policyFree=policyFree;
        }
        Result resolve(Map<String,Result> leaves)throws Exception{
            require(leaves.keySet().equals(sources.keySet()),"NESTED_PROVIDER_INCOMPLETE");
            long count=0;
            for(Result leaf:leaves.values()){
                require(leaf!=null&&!leaf.rows.isEmpty()&&!leaf.capped&&leaf.ignored==0&&leaf.selectorMembers==0,"NESTED_PROVIDER_INCOMPLETE");
                count+=leaf.rows.size();
                require(count<=MAX_ROWS,"NESTED_PROVIDER_LIMIT");
            }
            Result result=new Result();result.format=format;
            parseClashSections(document,result,leaves,policyFree);
            result.resolvedProviderNames.addAll(sources.keySet());
            require(!result.capped&&!result.rows.isEmpty(),"NESTED_PROVIDER_LIMIT");
            return result;
        }
    }
    private static final java.util.regex.Pattern NESTED_KEY=java.util.regex.Pattern.compile("(?:^|[\\s{,])[\"']?(?:proxy-providers|proxy-groups)[\"']?\\s*:");
    private static final java.util.regex.Pattern URI_START=java.util.regex.Pattern.compile("(?i)^[a-z][a-z0-9+.-]*://");
    private static final java.util.regex.Pattern URI_ADDITIONAL=java.util.regex.Pattern.compile("(?i)\\s+[a-z][a-z0-9+.-]*://");
    private static String stripped(String value){
        String s=value.trim();return s.startsWith("\uFEFF")?s.substring(1).trim():s;
    }
    private static JSONObject strictNestedRoot(String raw)throws Exception{
        // Use the same safe constructor for YAML and JSON, including duplicate
        // key rejection and bounded nesting. Quoted/escaped keys are not lost.
        org.yaml.snakeyaml.LoaderOptions options=new org.yaml.snakeyaml.LoaderOptions();
        options.setAllowDuplicateKeys(false);options.setAllowRecursiveKeys(false);
        options.setMaxAliasesForCollections(0);options.setNestingDepthLimit(24);options.setCodePointLimit(MAX_INPUT);
        Object root=new org.yaml.snakeyaml.Yaml(new org.yaml.snakeyaml.constructor.SafeConstructor(options)).load(raw);
        require(root instanceof Map,"NESTED_PROVIDER_SCHEMA");
        return (JSONObject)clashJson(root,0);
    }
    private static boolean containsProviderDeclaration(Object root,int depth){
        // No unbounded recursive scan of an unrelated legacy JSON document.
        if(depth>24)return false;
        if(root instanceof JSONObject){
            JSONObject object=(JSONObject)root;
            if(object.has("proxy-providers"))return true;
            Iterator<String> keys=object.keys();
            while(keys.hasNext())if(containsProviderDeclaration(object.opt(keys.next()),depth+1))return true;
        }else if(root instanceof JSONArray){
            JSONArray array=(JSONArray)root;
            for(int i=0;i<array.length();i++)if(containsProviderDeclaration(array.opt(i),depth+1))return true;
        }
        return false;
    }
    static NestedClashPlan nestedClashPlan(String input)throws Exception{
        require(input!=null&&input.length()<=MAX_INPUT,"NESTED_PROVIDER_LIMIT");
        String raw=stripped(input);boolean decoded=false;
        if(!raw.contains("://")&&!raw.startsWith("{")&&!raw.startsWith("[")&&!NESTED_KEY.matcher(raw).find()){
            try{raw=stripped(decode64(raw));decoded=true;}catch(IllegalArgumentException notBase64){return null;}
        }
        boolean json=raw.startsWith("{");
        // JSON can spell the key with escapes; inspect parsed names before
        // deciding it is unrelated. A wrapper with external provider
        // declarations is not a single resolvable publication.
        if(!json&&!raw.startsWith("[")&&!NESTED_KEY.matcher(raw).find()&&!looksLikeClash(raw))return null;
        JSONObject doc;
        if(json||raw.startsWith("[")){
            Object probe;
            try{probe=new JSONTokener(raw).nextValue();}
            catch(JSONException invalid){if(!NESTED_KEY.matcher(raw).find())return null;throw invalid;}
            if(!(probe instanceof JSONObject)){
                require(!containsProviderDeclaration(probe,0),"NESTED_PROVIDER_SCHEMA");return null;
            }
            JSONObject object=(JSONObject)probe;
            if(!object.has("proxy-providers")&&!object.has("proxy-groups")){
                require(!containsProviderDeclaration(object,0),"NESTED_PROVIDER_SCHEMA");return null;
            }
        }
        doc=clashRoot(raw);
        if(!doc.has("proxy-providers")){
            JSONArray groups=doc.optJSONArray("proxy-groups");
            if(groups!=null)for(int i=0;i<groups.length();i++){
                JSONObject group=groups.optJSONObject(i);
                require(group==null||!group.has("use"),"NESTED_PROVIDER_INCOMPLETE");
            }
            return null;
        }
        JSONObject providers=doc.optJSONObject("proxy-providers");
        require(providers!=null&&providers.length()<=16,"NESTED_PROVIDER_SCHEMA");
        Map<String,String> sources=new LinkedHashMap<>();long hours=-1;
        long localRows=0;
        Iterator<String> keys=providers.keys();
        while(keys.hasNext()){
            String name=keys.next();JSONObject provider=providers.optJSONObject(name);
            require(safeSelectName(name)&&provider!=null&&provider.opt("type") instanceof String,"NESTED_PROVIDER_SCHEMA");
            String type=provider.getString("type");
            if("inline".equals(type)){
                JSONArray payload=provider.optJSONArray("payload");
                require(onlyKeys(provider,"type","payload","health-check","interval")&&payload!=null&&payload.length()>0,"NESTED_PROVIDER_SCHEMA");
                localRows+=payload.length();require(localRows<=MAX_ROWS,"NESTED_PROVIDER_LIMIT");
                for(int i=0;i<payload.length();i++)require(payload.optJSONObject(i)!=null,"NESTED_PROVIDER_SCHEMA");
            }else{
                require("http".equals(type)&&onlyKeys(provider,"type","url","path","interval","health-check")
                    &&provider.opt("url") instanceof String&&!provider.getString("url").trim().isEmpty(),"NESTED_PROVIDER_SCHEMA");
                sources.put(name,provider.getString("url"));
            }
            if(provider.has("interval")){
                Object val=provider.opt("interval");
                require(val instanceof Integer||val instanceof Long,"NESTED_PROVIDER_INTERVAL");
                long seconds=((Number)val).longValue();
                require(seconds>0&&seconds<=365L*24*3600,"NESTED_PROVIDER_INTERVAL");
                hours=Math.max(hours,(seconds+3599)/3600);
            }
        }
        if(doc.has("proxies")){
            JSONArray proxies=doc.optJSONArray("proxies");require(proxies!=null,"NESTED_PROVIDER_SCHEMA");
            localRows+=proxies.length();require(localRows<=MAX_ROWS,"NESTED_PROVIDER_LIMIT");
            for(int i=0;i<proxies.length();i++)require(proxies.optJSONObject(i)!=null,"NESTED_PROVIDER_SCHEMA");
        }
        if(doc.has("proxy-groups")){
            JSONArray groups=doc.optJSONArray("proxy-groups");require(groups!=null,"NESTED_PROVIDER_SCHEMA");
            localRows+=groups.length();require(localRows<=MAX_ROWS,"NESTED_PROVIDER_LIMIT");
            for(int i=0;i<groups.length();i++){
                JSONObject group=groups.optJSONObject(i);require(group!=null,"NESTED_PROVIDER_SCHEMA");
                if(group.has("use")){
                    JSONArray refs=group.optJSONArray("use");require(refs!=null&&refs.length()>0,"NESTED_PROVIDER_SCHEMA");
                    for(int j=0;j<refs.length();j++)require(refs.opt(j) instanceof String&&providers.has(refs.getString(j)),"NESTED_PROVIDER_INCOMPLETE");
                }
            }
        }
        JSONObject sections=new JSONObject();Iterator<String> sectionKeys=doc.keys();
        while(sectionKeys.hasNext()){
            String key=sectionKeys.next();
            if("proxies".equals(key)||"proxy-groups".equals(key)||"proxy-providers".equals(key))sections.put(key,doc.get(key));
        }
        boolean policyFree=false;
        try{policyFree=onlyKeys(strictNestedRoot(raw),"proxies","proxy-groups","proxy-providers");}
        catch(Exception unsupportedRootPolicy){/* Inventory is still represented; no group translation. */}
        return new NestedClashPlan(sections,sources,hours,decoded?(json?"BASE64_JSON":"BASE64_YAML"):(json?"JSON":"YAML"),policyFree);
    }
    /** A leaf is a complete publication, never an instruction, URL fetch,
     * mixed file, error page, nested provider or serialized private marker. */
    static Result nestedClashLeaf(String input)throws Exception{
        require(input!=null&&input.length()<=MAX_INPUT,"NESTED_PROVIDER_LIMIT");
        String raw=stripped(input);
        if(!raw.startsWith("{")&&!raw.contains("://")&&!looksLikeClash(raw)){
            try{raw=stripped(decode64(raw));}catch(IllegalArgumentException notBase64){/* strict YAML below */}
        }
        String[] lines=raw.split("\\r?\\n");
        ArrayList<String> uris=new ArrayList<>();boolean whole=true;
        for(String line:lines){
            String value=line.trim();if(value.isEmpty())continue;
            if(!URI_START.matcher(value).find()||URI_ADDITIONAL.matcher(value).find()){whole=false;break;}
            uris.add(value);
        }
        Result result=new Result();
        if(whole&&!uris.isEmpty()){
            require(uris.size()<=MAX_ROWS,"NESTED_PROVIDER_LIMIT");
            for(String uri:uris){
                require(!externalRouting(uri),"NESTED_PROVIDER_SCHEMA");
                String kind=scheme(uri);
                try{
                    // Ordinary HTTP(S) addresses are not proxy configurations.
                    require(!("http".equalsIgnoreCase(kind)&&!explicitPlainHttpProxy(uri))
                        &&!("https".equalsIgnoreCase(kind)&&!explicitHttpsProxy(uri)),"PROTOCOL");
                    Profile profile=parseUri(uri).publication("",uriDescription(uri));
                    String exact=uriName(uri);
                    result.accept(profile);
                    if(safeSelectName(exact)&&exact.equals(profile.name))result.nestedExactLeafNames.add(exact);
                }catch(Exception e){result.skip(kind,reason(e),uriName(uri),uriDescription(uri));}
            }
        }else{
            JSONObject leaf=strictNestedRoot(raw);
            require(onlyKeys(leaf,"proxies"),"NESTED_PROVIDER_SCHEMA");
            JSONArray list=leaf.optJSONArray("proxies");
            require(list!=null&&list.length()>0&&list.length()<=MAX_ROWS,"NESTED_PROVIDER_SCHEMA");
            for(int i=0;i<list.length();i++){
                JSONObject row=list.optJSONObject(i);require(row!=null,"NESTED_PROVIDER_SCHEMA");
                int before=result.rows.size();acceptClashRow(row,result);
                if(result.rows.size()==before+1&&row.opt("name") instanceof String){
                    Row accepted=result.rows.get(before);String exact=row.getString("name");
                    if(accepted.profile!=null&&safeSelectName(exact)&&exact.equals(accepted.name))result.nestedExactLeafNames.add(exact);
                }
            }
        }
        require(!result.rows.isEmpty()&&!result.capped,"NESTED_PROVIDER_INCOMPLETE");
        return result;
    }
    private static void parseClashRows(JSONArray list,Result result){
        for(int i=0;i<list.length()&&!result.full();i++){
            JSONObject row=list.optJSONObject(i);
            if(row==null){result.skip("","MALFORMED");continue;}
            acceptClashRow(row,result);
        }
    }
    private static void acceptClashRow(JSONObject row,Result result){
        try{result.accept(fromClash(row).publication("",jsonDescription(row)));}
        catch(Exception e){result.skip(row.optString("type"),reason(e),jsonName(row),jsonDescription(row));}
    }
    private static boolean clashBool(JSONObject row,String key,boolean fallback){
        if(!row.has(key))return fallback;
        Object value=row.opt(key);require(value instanceof Boolean,"CLASH_EXTRA");
        return (Boolean)value;
    }
    private static String clashString(JSONObject row,String key,String fallback){
        if(!row.has(key))return fallback;
        Object value=row.opt(key);require(value instanceof String,"CLASH_EXTRA");
        return (String)value;
    }
    private static JSONObject fromClashOptions(JSONObject row,String key,String... allowed){
        if(!row.has(key))return new JSONObject();
        JSONObject opts=row.optJSONObject(key);require(opts!=null&&onlyKeys(opts,allowed),"CLASH_EXTRA");
        return opts;
    }
    private static Profile fromClash(JSONObject row)throws Exception{
        String type=clashString(row,"type",""),name=clashString(row,"name","");
        if(Arrays.asList("socks5","http","https").contains(type))return fromSimpleProvider(row,name,true);
        require(Arrays.asList("vless","vmess","trojan","ss","hysteria2").contains(type),"PROTOCOL");
        // A narrowly supported schema; do not silently discard traffic-affecting fields.
        HashSet<String> allowed=new HashSet<>(Arrays.asList("name","type","server","port","udp","network","description","serverDescription","server_description","subtitle","tls","servername","sni","skip-cert-verify","client-fingerprint","fingerprint","alpn","reality-opts","ws-opts","grpc-opts","xhttp-opts","httpupgrade-opts"));
        if("vless".equals(type))allowed.addAll(Arrays.asList("uuid","flow","encryption"));
        if("vmess".equals(type))allowed.addAll(Arrays.asList("uuid","alterId","cipher"));
        if("trojan".equals(type)||"ss".equals(type)||"hysteria2".equals(type))allowed.add("password");
        if("ss".equals(type))allowed.add("cipher");
        require(onlyKeys(row,allowed.toArray(new String[0])),"CLASH_EXTRA");
        require(clashBool(row,"udp",true),"CLASH_EXTRA");
        require(!clashBool(row,"skip-cert-verify",false),"INSECURE_TLS");
        String host=clashString(row,"server",""),portText=row.optString("port","");
        require(portText.matches("[0-9]{1,5}"),"ENDPOINT");
        int port=Integer.parseInt(portText);
        require(port>0&&port<=65535&&!host.isEmpty(),"ENDPOINT");
        String protocol="ss".equals(type)?"shadowsocks":"hysteria2".equals(type)?"hysteria":type;
        JSONObject settings=new JSONObject().put("address",host).put("port",port);
        if("vless".equals(type))settings.put("id",clashString(row,"uuid","")).put("encryption",clashString(row,"encryption","none")).put("flow",clashString(row,"flow",""));
        else if("vmess".equals(type)){
            require(!row.has("alterId")||"0".equals(row.optString("alterId")),"ALTER_ID");
            settings.put("id",clashString(row,"uuid","")).put("alterId",0).put("security",clashString(row,"cipher","auto"));
        }else settings.put("password",clashString(row,"password",""));
        if("ss".equals(type))settings.put("method",clashString(row,"cipher",""));
        String network=normalizeNetwork(clashString(row,"network","tcp"));
        JSONObject stream=new JSONObject().put("network",network).put("security","none");
        String path="",authority="",mode="",service="";
        if("ws".equals(network)){
            JSONObject opts=fromClashOptions(row,"ws-opts","path","headers","max-early-data","early-data-header-name");
            path=clashString(opts,"path","");
            require(!opts.has("max-early-data")||"0".equals(opts.optString("max-early-data")),"WS_EARLY_DATA");
            require(clashString(opts,"early-data-header-name","").isEmpty(),"WS_EARLY_DATA");
            JSONObject headers=fromClashOptions(opts,"headers","Host","host");
            require(headers.length()<=1,"TRANSPORT_HEADERS");
            authority=clashString(headers,"Host",clashString(headers,"host",""));
        }else if("grpc".equals(network)){
            JSONObject opts=fromClashOptions(row,"grpc-opts","grpc-service-name");
            service=clashString(opts,"grpc-service-name","");
        }else if("xhttp".equals(network)){
            JSONObject opts=fromClashOptions(row,"xhttp-opts","path","host","mode");
            path=clashString(opts,"path","");authority=clashString(opts,"host","");mode=clashString(opts,"mode","");
        }else if("httpupgrade".equals(network)){
            JSONObject opts=fromClashOptions(row,"httpupgrade-opts","path","host");
            path=clashString(opts,"path","");authority=clashString(opts,"host","");
        }
        for(String opt:new String[]{"ws","grpc","xhttp","httpupgrade"})
            require(!row.has(opt+"-opts")||opt.equals(network),"CLASH_EXTRA");
        if("ss".equals(type)||"hysteria2".equals(type))require("tcp".equals(network),"TRANSPORT");
        setTransport(stream,network,path,authority,mode,service,"");
        boolean tls=clashBool(row,"tls","trojan".equals(type)||"hysteria2".equals(type));
        String sni=clashString(row,"servername",clashString(row,"sni",host)),fp=clashString(row,"client-fingerprint","");
        require(!row.has("servername")||!row.has("sni")||row.optString("servername").equals(row.optString("sni")),"CLASH_EXTRA");
        String certPin=clashString(row,"fingerprint","").replace(":","");
        if(!certPin.isEmpty())require(certPin.matches("(?i)[0-9a-f]{64}"),"TLS_EXTRA");
        require(tls||(!row.has("reality-opts")&&fp.isEmpty()&&certPin.isEmpty()&&!row.has("alpn")&&!row.has("sni")&&!row.has("servername")),"SECURITY");
        if(row.has("reality-opts")){
            require("vless".equals(type)&&tls&&certPin.isEmpty()&&!row.has("alpn"),"SECURITY");
            JSONObject reality=fromClashOptions(row,"reality-opts","public-key","short-id");
            JSONObject out=new JSONObject().put("serverName",sni).put("password",clashString(reality,"public-key","")).put("shortId",clashString(reality,"short-id","")).put("fingerprint",fp.isEmpty()?"chrome":fp);
            stream.put("security","reality").put("realitySettings",out);
        }else if(tls){
            JSONObject out=new JSONObject().put("serverName",sni);
            if(!fp.isEmpty())out.put("fingerprint",fp);
            if(!certPin.isEmpty())out.put("pinnedPeerCertSha256",certPin);
            if(row.has("alpn")){
                JSONArray alpn=row.optJSONArray("alpn");require(alpn!=null,"TLS_EXTRA");
                for(int i=0;i<alpn.length();i++)require(alpn.opt(i) instanceof String,"TLS_EXTRA");
                out.put("alpn",alpn);
            }
            stream.put("security","tls").put("tlsSettings",out);
        }
        if("ss".equals(type))require(!tls,"SECURITY");
        if("hysteria2".equals(type)){
            require(tls&&!settings.optString("password").isEmpty(),"CREDENTIAL");
            String auth=settings.getString("password");settings.remove("password");settings.put("version",2);stream.put("network","hysteria").put("hysteriaSettings",new JSONObject().put("version",2).put("auth",auth));
        }
        return validateOutbound(new JSONObject().put("protocol",protocol).put("settings",settings).put("streamSettings",stream),name.trim().isEmpty()?"Запись без названия":name);
    }
    private static void parseJson(Object raw,Result result,int depth) throws Exception {
        if(depth>4){result.skip("","NESTING");return;}
        if(result.full())return;
        if(raw instanceof JSONArray) {
            JSONArray a=(JSONArray)raw;
            for(int i=0;i<a.length();i++){if(result.full())break;parseJson(a.opt(i),result,depth+1);}
            return;
        }
        if(raw instanceof String){
            String link=((String)raw).trim();
            if(externalRouting(link)){result.ignored++;return;}
            try{result.accept(parseUri(link).publication("",uriDescription(link)));}catch(Exception e){result.skip(scheme(link),reason(e),uriName(link),uriDescription(link));}
            return;
        }
        if(!(raw instanceof JSONObject)){result.skip("","MALFORMED");return;}
        JSONObject obj=(JSONObject)raw;
        // An explicitly routed outbounds document must be classified before
        // alternative wrapper schemas, including malformed hybrid payloads.
        if(obj.has("route")&&obj.has("outbounds")){
            JSONArray routed=obj.optJSONArray("outbounds");
            if(routed==null)result.skip("group","JSON_SCHEMA",title(obj),jsonDescription(obj));
            else parseSingBoxRoute(obj,routed,result);
            return;
        }
        if("amneziawg".equalsIgnoreCase(obj.optString("type"))&&obj.has("servers")){inventoryAwgEnvelope(obj,result);return;}
        if(clashContainer(obj)){parseClashSections(obj,result);return;}
        if(obj.has("type")&&obj.has("server")&&obj.has("port")&&!obj.has("server_port")){acceptClashRow(obj,result);return;}
        if(!obj.has("protocol")&&!obj.has("type")&&!obj.has("outbounds")){
            String link=obj.optString("link",obj.optString("url",""));
            if(externalRouting(link)){result.ignored++;return;}
            if(!link.isEmpty()&&link.contains("://")&&(!link.startsWith("https://")||explicitHttpsProxy(link))){
                String published=jsonName(obj),subtitle=jsonDescription(obj);
                try{result.accept(parseUri(link).publication(published,subtitle.isEmpty()?uriDescription(link):subtitle));}
                catch(Exception e){result.skip(scheme(link),reason(e),published.isEmpty()?uriName(link):published,subtitle.isEmpty()?uriDescription(link):subtitle);}return;
            }
            boolean wrapped=false;
            // Only recognized containers; never interpret arbitrary metadata URLs as a server.
            Iterator<String> fields=obj.keys();
            while(fields.hasNext()){
                String field=fields.next();
                if(Arrays.asList("configs","config","data","servers","links","proxies","nodes","profiles","subscriptions").contains(field)){
                    Object child=obj.opt(field);
                    if(child instanceof JSONArray||child instanceof JSONObject){parseJson(child,result,depth+1);wrapped=true;}
                }
            }
            if(wrapped)return;
        }
        JSONArray outbounds=obj.optJSONArray("outbounds");
        if(outbounds!=null) {
            JSONObject routing=obj.optJSONObject("routing");
            JSONArray balancers=routing==null?null:routing.optJSONArray("balancers");
            JSONArray rules=routing==null?null:routing.optJSONArray("rules"); boolean usesBalancer=false;
            if(rules!=null)for(int i=0;i<rules.length();i++){JSONObject rule=rules.optJSONObject(i);if(rule!=null&&!rule.optString("balancerTag").isEmpty())usesBalancer=true;}
            if(balancers!=null&&balancers.length()>0){
                String name=title(obj);if(name.isEmpty()&&balancers.optJSONObject(0)!=null)name=balancers.optJSONObject(0).optString("tag");
                try{require(usesBalancer,"GROUP_BALANCER");result.accept(parseBalancerDocument(obj,outbounds,name).publication(name,jsonDescription(obj)));}
                catch(Exception e){result.skip("selector",reason(e),name,jsonDescription(obj));}
                return;
            }
            // Do not turn a custom provider routing policy into independent
            // connectable nodes or choose an unrelated first outbound. A single
            // all-traffic rule to the sole proxy is the only trivial translation.
            if(rules!=null&&rules.length()>0&&!trivialRoute(outbounds,rules)){
                String name=title(obj);if(name.isEmpty())name=jsonName(outbounds.optJSONObject(0));
                result.skip("group","ROUTING_UNSUPPORTED",name,jsonDescription(obj));return;
            }
            if(hasChain(outbounds)||obj.has("ventoChainVersion")){parseChainDocument(obj,outbounds,result);return;}
            String name=title(obj);
            int supportedCount=0;
            SingBoxCatalogIndex catalogIndex=null;
            for(int i=0;i<outbounds.length();i++){
                JSONObject o=outbounds.optJSONObject(i);
                if(o!=null&&(supported(o.optString("protocol"))||singBoxSupported(o.optString("type"))))supportedCount++;
            }
            for(int i=0;i<outbounds.length();i++) {
                if(result.full())break;
                JSONObject o=outbounds.optJSONObject(i);
                if(o==null){result.skip("","MALFORMED");continue;}
                String protocol=o.optString("protocol");
                if(!supported(protocol)){
                    String type=o.optString("type");
                    if(protocol.isEmpty()&&"selector".equals(type)&&singBoxRouteDocument(obj)&&!obj.has("route")){
                        try{
                            if(catalogIndex==null)catalogIndex=new SingBoxCatalogIndex(outbounds);
                            Selector selector=singBoxCatalogSelector(o,catalogIndex);
                            require(result.selectorMembers+selector.names.size()<=MAX_ROWS,"JSON_SCHEMA");
                            if(selector.names.size()==1)result.acceptFixedSelector(selector);
                            else result.acceptPublishedSelector(selector);
                        }catch(Exception unsupported){result.skip(type,"JSON_SCHEMA",jsonName(o),jsonDescription(o));}
                        continue;
                    }
                    if(Arrays.asList("freedom","direct","blackhole","block","dns").contains(protocol)||Arrays.asList("direct","block","dns").contains(type)){result.ignored++;continue;}
                    if(protocol.isEmpty()&&singBoxSupported(type)&&o.has("server")){
                        try{result.accept(fromSingBox(o,supportedCount==1&&!name.isEmpty()?name:title(o)).publication("",supportedCount==1&&!jsonDescription(obj).isEmpty()?jsonDescription(obj):jsonDescription(o)));}
                        catch(Exception e){result.skip(type,reason(e),supportedCount==1&&!name.isEmpty()?name:jsonName(o),supportedCount==1&&!jsonDescription(obj).isEmpty()?jsonDescription(obj):jsonDescription(o));}
                        continue;
                    }
                    result.skip(protocol.isEmpty()?type:protocol,protocol.isEmpty()&&!type.isEmpty()?"JSON_SCHEMA":"PROTOCOL",jsonName(o),jsonDescription(o));continue;
                }
                try {
                    // A true standalone publication retains its name. For multiple
                    // physical outbounds keep their own tags, not repeated document titles.
                    String own=title(o);
                    if(own.isEmpty())own=o.optString("tag");
                    result.accept(validateOutbound(new JSONObject(o.toString()),supportedCount==1&&!name.isEmpty()?name:own).publication("",supportedCount==1&&!jsonDescription(obj).isEmpty()?jsonDescription(obj):jsonDescription(o)));
                }
                catch(Exception e){result.skip(protocol,reason(e),supportedCount==1&&!name.isEmpty()?name:jsonName(o),supportedCount==1&&!jsonDescription(obj).isEmpty()?jsonDescription(obj):jsonDescription(o));}
            }
        } else {
            String protocol=obj.optString("protocol"),type=obj.optString("type");
            if(protocol.isEmpty()&&!type.isEmpty()){
                if(singBoxSupported(type)&&obj.has("server")){
                    try{result.accept(fromSingBox(obj,title(obj)).publication("",jsonDescription(obj)));}catch(Exception e){result.skip(type,reason(e),jsonName(obj),jsonDescription(obj));}
                }else result.skip(type,"JSON_SCHEMA",jsonName(obj),jsonDescription(obj));
                return;
            }
            if(protocol.isEmpty()&&type.isEmpty()&&obj.has("server")&&obj.has("server_port")&&obj.has("method")&&obj.has("password")){
                try{JSONObject ss=new JSONObject(obj.toString()).put("type","shadowsocks");result.accept(fromSingBox(ss,title(obj)));}
                catch(Exception e){result.skip("shadowsocks",reason(e),jsonName(obj));}return;
            }
            try {result.accept(validateOutbound(new JSONObject(obj.toString()),title(obj)).publication("",jsonDescription(obj)));}
            catch(Exception e){result.skip(protocol,reason(e),jsonName(obj),jsonDescription(obj));}
        }
    }
    private static boolean trivialRoute(JSONArray outbounds,JSONArray rules){
        if(rules.length()!=1)return false;
        JSONObject rule=rules.optJSONObject(0);
        if(rule==null||!onlyKeys(rule,"type","network","outboundTag")||!"field".equals(rule.optString("type","field")))return false;
        String network=rule.optString("network","");
        if(!network.isEmpty()&&!"tcp,udp".equals(network)&&!"udp,tcp".equals(network))return false;
        String target=rule.optString("outboundTag","");
        if(target.isEmpty())return false;
        int proxyCount=0;boolean matches=false;
        for(int i=0;i<outbounds.length();i++){
            JSONObject node=outbounds.optJSONObject(i);
            if(node!=null&&supported(node.optString("protocol"))){proxyCount++;matches|=target.equals(node.optString("tag"));}
        }
        // Only a sole known proxy at the default position can be copied without
        // changing complete routing semantics.
        JSONObject first=outbounds.optJSONObject(0);
        return proxyCount==1&&matches&&first!=null&&target.equals(first.optString("tag"))&&supported(first.optString("protocol"));
    }
    private static boolean onlyKeys(JSONObject object,String...allowed){
        if(object==null)return true;
        HashSet<String> keys=new HashSet<>(Arrays.asList(allowed));
        Iterator<String> fields=object.keys();while(fields.hasNext())if(!keys.contains(fields.next()))return false;
        return true;
    }
    private static ArrayList<String> selectors(JSONArray selectors)throws Exception{
        require(selectors!=null&&selectors.length()>0&&selectors.length()<=32,"GROUP_BALANCER");
        ArrayList<String> result=new ArrayList<>();
        for(int i=0;i<selectors.length();i++){
            Object raw=selectors.get(i);require(raw instanceof String,"GROUP_BALANCER");
            String s=(String)raw;require(!s.trim().isEmpty()&&s.length()<=160,"GROUP_BALANCER");result.add(s);
        }
        return result;
    }
    private static boolean selected(String tag,List<String> selectors){
        for(String selector:selectors)if(tag.startsWith(selector))return true;
        return false;
    }
    private static JSONObject safeGroupMember(JSONObject source,String tag)throws Exception{
        // A logical group may only contain independently dialled, validated proxy
        // members. Explicitly refuse chains, direct routes and arbitrary file/options.
        require(supported(source.optString("protocol"))&&!simpleProxy(source.optString("protocol"))&&!source.has("proxySettings"),"GROUP_BALANCER");
        require(onlyKeys(source,"protocol","settings","streamSettings","tag","remarks","name","title","ps","remark","display_name","displayName"),"GROUP_BALANCER");
        JSONObject member=validateOutbound(new JSONObject(source.toString()),tag).outbound;
        JSONObject stream=member.getJSONObject("streamSettings"),settings=member.getJSONObject("settings");
        require(onlyKeys(settings,"address","port","id","encryption","flow","security","alterId","password","method","version","level","email"),"GROUP_BALANCER");
        require(onlyKeys(stream,"network","security","tlsSettings","realitySettings","tcpSettings","rawSettings","wsSettings","xhttpSettings","splithttpSettings","grpcSettings","httpupgradeSettings","hysteriaSettings"),"GROUP_BALANCER");
        JSONObject tls=stream.optJSONObject("tlsSettings"),reality=stream.optJSONObject("realitySettings");
        require(onlyKeys(tls,"serverName","fingerprint","alpn","pinnedPeerCertSha256","verifyPeerCertByName","minVersion","maxVersion","allowInsecure")&&onlyKeys(reality,"serverName","fingerprint","password","publicKey","shortId","spiderX"),"GROUP_BALANCER");
        for(String key:new String[]{"tcpSettings","rawSettings"}){
            JSONObject v=stream.optJSONObject(key);JSONObject header=v==null?null:v.optJSONObject("header");
            require(onlyKeys(v,"header")&&onlyKeys(header,"type")&&(header==null||"none".equals(header.optString("type","none"))),"GROUP_BALANCER");
        }
        for(String key:new String[]{"wsSettings","httpupgradeSettings"})require(onlyKeys(stream.optJSONObject(key),"host","path","headers"),"GROUP_BALANCER");
        for(String key:new String[]{"xhttpSettings","splithttpSettings"})require(onlyKeys(stream.optJSONObject(key),"host","path","mode","headers"),"GROUP_BALANCER");
        require(onlyKeys(stream.optJSONObject("grpcSettings"),"serviceName","authority","multiMode")&&onlyKeys(stream.optJSONObject("hysteriaSettings"),"version","auth"),"GROUP_BALANCER");
        return new JSONObject().put("protocol",member.getString("protocol")).put("settings",settings).put("streamSettings",stream);
    }
    private static Profile parseBalancerDocument(JSONObject obj,JSONArray all,String name)throws Exception {
        require(!displayName(name).isEmpty(),"GROUP_BALANCER");
        JSONObject routing=obj.getJSONObject("routing");
        JSONArray definitions=routing.getJSONArray("balancers"),rules=routing.getJSONArray("rules");
        require(definitions.length()==1&&rules.length()==1&&onlyKeys(routing,"balancers","rules","domainStrategy"),"GROUP_BALANCER");
        JSONObject balance=definitions.getJSONObject(0),rule=rules.getJSONObject(0);
        require(onlyKeys(balance,"tag","selector","strategy","fallbackTag")&&onlyKeys(rule,"type","network","inboundTag","balancerTag"),"GROUP_BALANCER");
        require("field".equals(rule.optString("type","field"))&&!balance.optString("tag").isEmpty()&&balance.optString("tag").equals(rule.optString("balancerTag")),"GROUP_BALANCER");
        String network=rule.optString("network","tcp,udp");
        require("tcp,udp".equals(network)||"udp,tcp".equals(network)||network.isEmpty(),"GROUP_BALANCER");
        JSONObject strategy=balance.optJSONObject("strategy");
        require(onlyKeys(strategy,"type","settings")&&(strategy==null||strategy.optJSONObject("settings")==null||strategy.optJSONObject("settings").length()==0),"GROUP_BALANCER");
        String mode=strategy==null?"random":strategy.optString("type","random").toLowerCase(Locale.ROOT);
        require(Arrays.asList("random","roundrobin","leastping").contains(mode),"GROUP_BALANCER");
        ArrayList<String> filters=selectors(balance.getJSONArray("selector"));
        JSONArray members=new JSONArray(),tags=new JSONArray();
        HashSet<String> seen=new HashSet<>();ArrayList<String> originals=new ArrayList<>();
        String wantedFallback=balance.optString("fallbackTag",""),fallback="";
        for(int i=0;i<all.length();i++){
            JSONObject candidate=all.optJSONObject(i);if(candidate==null)continue;
            String tag=candidate.optString("tag","");if(tag.isEmpty()||!selected(tag,filters))continue;
            require(seen.add(tag)&&members.length()<32,"GROUP_BALANCER");
            JSONObject member=safeGroupMember(candidate,tag);
            String internal=String.format(Locale.ROOT,"vg%04d",members.length());
            members.put(member.put("tag",internal));tags.put(internal);originals.add(tag);
            if(tag.equals(wantedFallback))fallback=internal;
        }
        require(members.length()>0&&(wantedFallback.isEmpty()||!fallback.isEmpty()),"GROUP_BALANCER");
        for(String filter:filters){boolean found=false;for(String tag:originals)if(tag.startsWith(filter)){found=true;break;}require(found,"GROUP_BALANCER");}
        JSONObject safeBalance=new JSONObject().put("tag","vento-group").put("selector",tags).put("strategy",new JSONObject().put("type",mode));
        if(!fallback.isEmpty())safeBalance.put("fallbackTag",fallback);
        JSONObject doc=new JSONObject().put("remarks",displayName(name)).put("outbounds",members).put("routing",new JSONObject().put("balancers",new JSONArray().put(safeBalance)).put("rules",new JSONArray().put(new JSONObject().put("type","field").put("network","tcp,udp").put("balancerTag","vento-group"))));
        require(!obj.has("burstObservatory"),"GROUP_BALANCER");
        JSONObject observer=obj.optJSONObject("observatory");
        if(observer!=null){
            require(onlyKeys(observer,"subjectSelector","probeURL","probeInterval","enableConcurrency"),"GROUP_BALANCER");
            ArrayList<String> subjects=selectors(observer.getJSONArray("subjectSelector"));
            for(String tag:originals)require(selected(tag,subjects),"GROUP_BALANCER");
            for(int i=0;i<all.length();i++){
                JSONObject candidate=all.optJSONObject(i);String tag=candidate==null?"":candidate.optString("tag","");
                if(!tag.isEmpty()&&selected(tag,subjects))require(seen.contains(tag),"GROUP_BALANCER");
            }
            String url=observer.optString("probeURL","https://www.google.com/generate_204");
            require(Arrays.asList("https://www.google.com/generate_204","https://www.gstatic.com/generate_204","https://connectivitycheck.gstatic.com/generate_204","https://cp.cloudflare.com/generate_204").contains(url),"GROUP_BALANCER");
            String interval=observer.optString("probeInterval","60s");
            require(interval.matches("[1-9][0-9]{0,4}[smh]"),"GROUP_BALANCER");
            int amount=Integer.parseInt(interval.substring(0,interval.length()-1));
            long seconds=amount*(interval.endsWith("h")?3600L:interval.endsWith("m")?60L:1L);
            require(seconds>=30&&seconds<=86400,"GROUP_BALANCER");
            doc.put("observatory",new JSONObject().put("subjectSelector",tags).put("probeURL",url).put("probeInterval",interval).put("enableConcurrency",observer.optBoolean("enableConcurrency",false)));
        }else require(!"leastping".equals(mode)&&wantedFallback.isEmpty(),"GROUP_BALANCER");
        String label="leastping".equals(mode)?"Минимальная задержка":"roundrobin".equals(mode)?"По очереди":"Случайный выбор";
        String description=members.length()==1&&"roundrobin".equals(mode)&&observer==null?"Группа / один сервер":"AUTO / "+label+" · "+members.length()+" узлов";
        return new Profile(displayName(name),description,members.getJSONObject(0),new JSONArray(),doc);
    }
    // Chain outbounds are a single published profile; resolving a dependency as an
    // independent server would silently bypass the provider's intended path.
    private static String rawReference(JSONObject o){
        if(o==null)return "";
        JSONObject stream=o.optJSONObject("streamSettings"),sock=stream==null?null:stream.optJSONObject("sockopt");
        JSONObject proxy=o.optJSONObject("proxySettings");
        String current=sock==null?"":sock.optString("dialerProxy","");
        return current.isEmpty()&&proxy!=null?proxy.optString("tag",""):current;
    }
    private static boolean hasChain(JSONArray all){
        for(int i=0;i<all.length();i++){
            JSONObject o=all.optJSONObject(i);
            if(o!=null&&(o.has("proxySettings")||!rawReference(o).isEmpty()))return true;
        }
        return false;
    }
    private static String normalizeReference(JSONObject o)throws Exception {
        JSONObject stream=o.optJSONObject("streamSettings");
        JSONObject sock=stream==null?null:stream.optJSONObject("sockopt");
        String current=sock==null?"":sock.optString("dialerProxy","");
        if(o.has("proxySettings")){
            JSONObject legacy=o.optJSONObject("proxySettings");
            require(legacy!=null&&legacy.optBoolean("transportLayer",false),"CHAIN_LEGACY_LAYER");
            String tag=legacy.optString("tag","");
            require(!tag.isEmpty()&&(current.isEmpty()||current.equals(tag)),"CHAIN_REFERENCE");
            if(stream==null){stream=new JSONObject().put("network","tcp").put("security","none");o.put("streamSettings",stream);}
            if(sock==null){sock=new JSONObject();stream.put("sockopt",sock);}
            sock.put("dialerProxy",tag);o.remove("proxySettings");current=tag;
        }
        return current;
    }
    private static void parseChainDocument(JSONObject obj,JSONArray all,Result result)throws Exception {
        LinkedHashMap<String,JSONObject> tagged=new LinkedHashMap<>();
        HashSet<String> referenced=new HashSet<>(),duplicate=new HashSet<>();
        ArrayList<JSONObject> roots=new ArrayList<>();
        for(int i=0;i<all.length();i++){
            JSONObject o=all.optJSONObject(i);if(o==null)continue;
            String tag=o.optString("tag","");
            if(!tag.isEmpty()&&tagged.put(tag,o)!=null)duplicate.add(tag);
            String ref=rawReference(o);if(!ref.isEmpty())referenced.add(ref);
            JSONObject legacy=o.optJSONObject("proxySettings");if(legacy!=null&&!legacy.optString("tag","").isEmpty())referenced.add(legacy.optString("tag"));
        }
        String entry=obj.optString("entryTag","");
        boolean saved=obj.has("ventoChainVersion");
        if(saved){
            if(obj.optInt("ventoChainVersion")!=1||entry.isEmpty()||!tagged.containsKey(entry)){result.skip("","CHAIN_REFERENCE");return;}
            roots.add(tagged.get(entry));
        }else{
            for(int i=0;i<all.length();i++){
                JSONObject o=all.optJSONObject(i);
                if(o==null){roots.add(null);continue;}
                String tag=o.optString("tag","");
                if(referenced.contains(tag)){result.ignored++;continue;}
                String proto=o.optString("protocol");
                if(Arrays.asList("freedom","direct","blackhole","block","dns").contains(proto))result.ignored++;
                else roots.add(o);
            }
        }
        if(roots.isEmpty()){result.skip("","CHAIN_CYCLE",jsonName(obj));return;}
        for(JSONObject root:roots){
            if(result.full())break;
            if(root==null){result.skip("","MALFORMED");continue;}
            String protocol=root.optString("protocol");
            String docName=title(obj);
            String name=roots.size()==1&&!docName.isEmpty()?docName:jsonName(root);
            try{
                require(supported(protocol),"CHAIN_PROTOCOL");
                JSONObject node=new JSONObject(root.toString());
                String ref=normalizeReference(node),tag=node.optString("tag","");
                if(ref.isEmpty()){
                    require(!saved,"CHAIN_REFERENCE");
                    result.accept(validateOutbound(node,name));continue;
                }
                require(!tag.isEmpty()&&!duplicate.contains(tag),"CHAIN_REFERENCE");
                HashSet<String> visited=new HashSet<>();visited.add(tag);
                Profile base=validateOutbound(node,name,true);
                JSONArray dependencies=new JSONArray();
                while(!ref.isEmpty()){
                    require(dependencies.length()<8,"CHAIN_DEPTH");
                    require(visited.add(ref),"CHAIN_CYCLE");
                    require(!duplicate.contains(ref)&&tagged.containsKey(ref),"CHAIN_REFERENCE");
                    JSONObject dep=new JSONObject(tagged.get(ref).toString());
                    String depProto=dep.optString("protocol");
                    String next=normalizeReference(dep);
                    if("freedom".equals(depProto)){
                        require(next.isEmpty(),"CHAIN_FREEDOM");
                        // A terminal freedom hop may be a provider's transport helper,
                        // but is never the default route or a separate selectable profile.
                        JSONObject conf=dep.optJSONObject("settings");
                        require(conf==null||conf.optString("redirect","").isEmpty(),"CHAIN_FREEDOM_REDIRECT");
                        JSONObject stream=dep.optJSONObject("streamSettings");
                        require(stream==null||(!stream.has("address")&&!stream.has("port")),"ENDPOINT_OVERRIDE");
                        dependencies.put(dep);
                    }else{
                        require(supported(depProto),"CHAIN_PROTOCOL");
                        dependencies.put(validateOutbound(dep,"",true).outbound);
                    }
                    ref=next;
                }
                result.accept(new Profile(base.name,base.description+" · Цепочка "+(dependencies.length()+1),base.outbound,dependencies).publication("",roots.size()==1&&!jsonDescription(obj).isEmpty()?jsonDescription(obj):jsonDescription(root)));
            }catch(Exception e){result.skip(protocol,reason(e),name);}
        }
    }
    private static boolean singBoxSupported(String type){
        return Arrays.asList("vless","vmess","trojan","shadowsocks","hysteria2","socks","http").contains(type);
    }
    /** Explicit subset translation, never import sing-box routing or silently weaken TLS. */
    private static Profile fromSingBox(JSONObject source,String title)throws Exception {
        String type=source.getString("type"),host=source.optString("server");
        if(simpleProxy(type))return fromSimpleProvider(source,title,false);
        require(source.optString("detour").isEmpty(),"CHAIN");
        require(!source.has("plugin")||source.optString("plugin").isEmpty(),"SS_PLUGIN");
        JSONObject mux=source.optJSONObject("multiplex");
        require(mux==null||!mux.optBoolean("enabled"),"MULTIPLEX");
        require(!source.has("server_ports")&&!source.has("hop_interval"),"PORT_HOP");
        require(!source.optBoolean("udp_over_tcp"),"UDP_OVER_TCP");
        require(!source.has("obfs")||source.isNull("obfs"),"HY2_OBFS");
        JSONObject settings=new JSONObject().put("address",host).put("port",source.optInt("server_port",-1));
        String protocol="hysteria2".equals(type)?"hysteria":type;
        JSONObject outbound=new JSONObject().put("protocol",protocol).put("settings",settings);
        if("vless".equals(type)){
            settings.put("id",source.getString("uuid")).put("encryption",source.optString("encryption","none"));
            if(!source.optString("flow").isEmpty())settings.put("flow",source.optString("flow"));
        }else if("vmess".equals(type)){
            settings.put("id",source.getString("uuid")).put("alterId",source.optInt("alter_id",0)).put("security",source.optString("security","auto"));
        }else if("trojan".equals(type)||"shadowsocks".equals(type)){
            settings.put("password",source.getString("password"));
            if("shadowsocks".equals(type))settings.put("method",source.getString("method"));
        }else settings.put("version",2);
        JSONObject stream=new JSONObject().put("network","tcp").put("security","none");
        outbound.put("streamSettings",stream);
        JSONObject transport=source.optJSONObject("transport");
        if(transport!=null){
            String network=normalizeNetwork(transport.optString("type","tcp"));
            String authority="";
            JSONObject headers=transport.optJSONObject("headers");
            if(headers!=null){
                // Only Host has an explicit supported mapping; do not silently drop other authentication headers.
                require(headers.length()==0||(headers.length()==1&&headers.has("Host")),"TRANSPORT_HEADERS");
                authority=headers.optString("Host");
                require(!authority.startsWith("["),"TRANSPORT_HEADERS");
            }
            if(transport.has("host"))authority=transport.optString("host");
            require(!transport.has("max_early_data")||transport.optInt("max_early_data")==0,"WS_EARLY_DATA");
            setTransport(stream,network,transport.optString("path"),authority,transport.optString("mode"),transport.optString("service_name"),"");
            stream.put("network",network);
        }
        JSONObject tls=source.optJSONObject("tls");
        if(tls!=null&&tls.optBoolean("enabled")){
            require(!tls.optBoolean("insecure"),"INSECURE_TLS");
            JSONObject ech=tls.optJSONObject("ech");
            require(!tls.optBoolean("disable_sni")&&!tls.has("certificate")&&!tls.has("certificate_path")&&(ech==null||!ech.optBoolean("enabled")),"TLS_EXTRA");
            String sni=tls.optString("server_name",host);
            JSONObject reality=tls.optJSONObject("reality");
            JSONObject utls=tls.optJSONObject("utls");
            String fp=utls!=null&&utls.optBoolean("enabled")?utls.optString("fingerprint","chrome"):"";
            if(reality!=null&&reality.optBoolean("enabled")){
                JSONObject r=new JSONObject().put("serverName",sni).put("password",reality.getString("public_key")).put("shortId",reality.optString("short_id")).put("fingerprint",fp.isEmpty()?"chrome":fp);
                stream.put("security","reality").put("realitySettings",r);
            }else{
                JSONObject t=new JSONObject().put("serverName",sni);
                if(!fp.isEmpty())t.put("fingerprint",fp);
                if(tls.optJSONArray("alpn")!=null)t.put("alpn",tls.optJSONArray("alpn"));
                stream.put("security","tls").put("tlsSettings",t);
            }
        }
        if("hysteria2".equals(type)){
            require(transport==null,"TRANSPORT");
            require("tls".equals(stream.optString("security")),"SECURITY");
            stream.put("network","hysteria").put("hysteriaSettings",new JSONObject().put("version",2).put("auth",source.getString("password")));
        }
        String tag=source.optString("tag");
        if(!tag.isEmpty())outbound.put("tag",tag);
        return validateOutbound(outbound,title==null||title.isEmpty()?tag:title);
    }
    private static String title(JSONObject obj){
        for(String field:new String[]{"remarks","name","display_name","ps","title","remark","displayName"}){
            String value=obj.optString(field);
            if(!value.trim().isEmpty())return value;
        }
        return "";
    }
    private static String q(Uri uri,String key,String fallback){
        String query=uri.getEncodedQuery();
        if(query==null)return fallback;
        // A provider's literal '+' is data, not form-encoded whitespace.
        for(String pair:query.split("&")){
            int at=pair.indexOf('=');
            String name=Uri.decode(at<0?pair:pair.substring(0,at));
            if(name.equals(key))return at<0?"":Uri.decode(pair.substring(at+1));
        }
        return fallback;
    }
    private static String alias(Uri uri,String fallback,String...keys){
        for(String key:keys){String value=q(uri,key,"");if(!value.trim().isEmpty())return value;}
        return fallback;
    }
    private static String providerName(Uri uri){
        String raw=uri.getEncodedFragment();
        if(raw!=null){
            java.util.regex.Matcher description=java.util.regex.Pattern.compile("(?i)[?&]serverDescription=").matcher(raw);
            String visible=Uri.decode(description.find()?raw.substring(0,description.start()):raw);
            if(!visible.trim().isEmpty())return visible;
        }
        return alias(uri,"","remarks","name","ps","title","display_name","displayName");
    }
    private static String pin(Uri uri){
        String a=q(uri,"pinSHA256",""),b=q(uri,"pcs","");
        require(a.isEmpty()||b.isEmpty()||a.equals(b),"PIN_CONFLICT");
        return a.isEmpty()?b:a;
    }
    private static boolean yes(String s){return "1".equals(s)||"true".equalsIgnoreCase(s);}
    private static void require(boolean value){require(value,"INVALID_PROFILE");}
    private static void validateVlessId(String id){
        // Xray's pinned UUID parser permits a custom credential of 1..30 UTF-8 bytes.
        int bytes=id.getBytes(StandardCharsets.UTF_8).length;
        if(bytes>=1&&bytes<=30)return;
        require(id.matches("(?i)[0-9a-f]{32}|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"),"CREDENTIAL_ID");
    }
    private static void require(boolean value,String reason){if(!value)throw new Rejected(reason);}
    private static boolean supported(String p) {return Arrays.asList("vless","vmess","hysteria","trojan","shadowsocks","socks","http").contains(p);}
    static boolean simpleProxy(String protocol){return "socks".equals(protocol)||"http".equals(protocol);}
    private static boolean proxyPath(Uri uri){String p=uri.getEncodedPath();return p==null||p.isEmpty()||"/".equals(p);}
    static boolean explicitHttpsProxy(String raw){
        try{
            Uri u=Uri.parse(raw);String info=u.getEncodedUserInfo();
            return "https".equalsIgnoreCase(u.getScheme())&&u.getPort()>0&&u.getHost()!=null&&proxyPath(u)&&
                info!=null&&info.indexOf(':')>0&&u.getEncodedFragment()!=null&&!u.getEncodedFragment().isEmpty();
        }catch(Exception e){return false;}
    }
    static boolean explicitPlainHttpProxy(String raw){
        try{
            Uri u=Uri.parse(raw);return "http".equalsIgnoreCase(u.getScheme())&&u.getPort()>0&&u.getHost()!=null&&proxyPath(u)&&
                (u.getEncodedUserInfo()!=null||u.getEncodedFragment()!=null&&!u.getEncodedFragment().isEmpty());
        }catch(Exception e){return false;}
    }
    static boolean credentialedHttps(String raw){
        try{Uri u=Uri.parse(raw);return "https".equalsIgnoreCase(u.getScheme())&&u.getEncodedUserInfo()!=null;}
        catch(Exception e){return false;}
    }
    private static String strictString(JSONObject object,String key,String fallback){
        if(!object.has(key))return fallback;
        Object v=object.opt(key);require(v instanceof String,"PROXY_EXTRA");return (String)v;
    }
    private static boolean strictBool(JSONObject object,String key,boolean fallback){
        if(!object.has(key))return fallback;
        Object v=object.opt(key);require(v instanceof Boolean,"PROXY_EXTRA");return (Boolean)v;
    }
    private static int simplePort(JSONObject object,String key){
        Object value=object.opt(key);
        require(value instanceof Integer||value instanceof Long||value instanceof String,"ENDPOINT");
        String raw=value.toString();require(raw.matches("[0-9]{1,5}"),"ENDPOINT");
        int port=Integer.parseInt(raw);require(port>0&&port<=65535,"ENDPOINT");return port;
    }
    private static void proxyCredentials(JSONObject settings,String protocol,String user,String pass)throws Exception{
        require(user.getBytes(StandardCharsets.UTF_8).length<=255&&pass.getBytes(StandardCharsets.UTF_8).length<=255&&
            !user.matches("(?s).*\\p{Cntrl}.*")&&!pass.matches("(?s).*\\p{Cntrl}.*")&&
            (!"http".equals(protocol)||user.indexOf(':')<0)&&(!user.isEmpty()||pass.isEmpty()),"PROXY_AUTH");
        if(!user.isEmpty())settings.put("user",user).put("pass",pass);
    }
    private static JSONObject simpleStream(boolean tls,String host,String sni,String pin)throws Exception{
        JSONObject stream=new JSONObject().put("network","tcp").put("security",tls?"tls":"none");
        require(tls||(sni.isEmpty()&&pin.isEmpty()),"SECURITY");
        if(tls){
            JSONObject t=new JSONObject().put("serverName",sni.isEmpty()?host:sni).put("alpn",new JSONArray().put("http/1.1"));
            if(!pin.isEmpty()){
                require(pin.matches("(?i)[0-9a-f]{64}"),"PIN_CONFLICT");
                t.put("pinnedPeerCertSha256",pin).put("verifyPeerCertByName",t.getString("serverName"));
            }
            stream.put("tlsSettings",t);
        }
        return stream;
    }
    private static Profile parseSimpleUri(Uri u)throws Exception{
        String scheme=u.getScheme().toLowerCase(Locale.ROOT);
        String protocol=scheme.startsWith("socks")?"socks":"http";
        require(!"https".equals(scheme)||explicitHttpsProxy(u.toString()),"PROTOCOL");
        require(proxyPath(u)&&u.getHost()!=null&&u.getPort()>0&&u.getPort()<=65535,"ENDPOINT");
        HashSet<String> seen=new HashSet<>();
        if(u.getEncodedQuery()!=null)for(String pair:u.getEncodedQuery().split("&",-1)){
            String name=Uri.decode(pair.split("=",2)[0]);
            require(Arrays.asList("security","sni","allowInsecure","insecure","pinSHA256","pcs","serverDescription","server_description","description","subtitle","name","remarks").contains(name)&&seen.add(name),"PROXY_EXTRA");
        }
        for(String key:new String[]{"allowInsecure","insecure"})require(Arrays.asList("","0","false").contains(q(u,key,"").toLowerCase(Locale.ROOT)),"INSECURE_TLS");
        String sec=q(u,"security","");
        boolean tls=scheme.equals("https")||scheme.equals("https-proxy")||"tls".equals(sec);
        require(sec.isEmpty()||sec.equals(tls?"tls":"none"),"SECURITY");
        require(!tls||"http".equals(protocol),"SECURITY");
        JSONObject settings=new JSONObject().put("address",u.getHost()).put("port",u.getPort());
        String auth=u.getEncodedUserInfo();
        if(auth!=null){
            int colon=auth.indexOf(':');require(colon>0,"PROXY_AUTH");
            proxyCredentials(settings,protocol,Uri.decode(auth.substring(0,colon)),Uri.decode(auth.substring(colon+1)));
        }
        return validateSimpleProxy(new JSONObject().put("protocol",protocol).put("settings",settings)
            .put("streamSettings",simpleStream(tls,u.getHost(),q(u,"sni",""),pin(u))),providerName(u));
    }
    private static Profile fromSimpleProvider(JSONObject source,String title,boolean clash)throws Exception{
        require(onlyKeys(source,"type","name","tag","remarks","description","serverDescription","server_description","subtitle","display_name","server",clash?"port":"server_port","username","password","version","tls","sni","servername","skip-cert-verify","udp","network"),"PROXY_EXTRA");
        String type=source.getString("type"),protocol=type.startsWith("socks")?"socks":"http";
        require(!source.has("version")||"socks".equals(protocol)&&"5".equals(strictString(source,"version","5")),"PROTOCOL");
        require(!source.has("network")||"tcp".equals(strictString(source,"network",""))&&!protocol.equals("socks"),"TRANSPORT");
        require(!source.has("udp")||strictBool(source,"udp",false)==protocol.equals("socks"),"PROXY_EXTRA");
        require(!strictBool(source,"skip-cert-verify",false),"INSECURE_TLS");
        String host=strictString(source,"server",""),sni=aliasSimple(source,"sni","servername");
        int port=simplePort(source,clash?"port":"server_port");
        boolean tls=type.equals("https");
        if(source.has("tls")){
            if(clash){
                boolean enabled=strictBool(source,"tls",false);
                require(!tls||enabled,"SECURITY");tls|=enabled;
            }else{
                JSONObject t=source.optJSONObject("tls");
                require(t!=null&&onlyKeys(t,"enabled","server_name","insecure","alpn"),"TLS_EXTRA");
                require(!strictBool(t,"insecure",false),"INSECURE_TLS");tls=strictBool(t,"enabled",false);
                String nested=strictString(t,"server_name","");
                require(nested.isEmpty()||sni.isEmpty()||nested.equals(sni),"TLS_EXTRA");if(!nested.isEmpty())sni=nested;
                require(!t.has("alpn")||tls&&http1Alpn(t.optJSONArray("alpn")),"TLS_EXTRA");
            }
        }
        require(!tls||protocol.equals("http"),"SECURITY");
        JSONObject settings=new JSONObject().put("address",host).put("port",port);
        proxyCredentials(settings,protocol,strictString(source,"username",""),strictString(source,"password",""));
        return validateSimpleProxy(new JSONObject().put("protocol",protocol).put("settings",settings)
            .put("streamSettings",simpleStream(tls,host,sni,"")),title==null||title.isEmpty()?jsonName(source):title);
    }
    private static boolean http1Alpn(JSONArray a){return a!=null&&a.length()==1&&"http/1.1".equals(a.opt(0));}
    private static String aliasSimple(JSONObject o,String a,String b){
        String x=strictString(o,a,""),y=strictString(o,b,"");require(x.isEmpty()||y.isEmpty()||x.equals(y),"TLS_EXTRA");return x.isEmpty()?y:x;
    }
    private static Profile validateSimpleProxy(JSONObject o,String name)throws Exception{
        require(onlyKeys(o,"protocol","settings","streamSettings","tag","remarks","name","title","ps","remark","display_name","displayName","description","serverDescription","server_description","subtitle"),"PROXY_EXTRA");
        String protocol=o.getString("protocol");JSONObject source=o.getJSONObject("settings");
        if(source.has("servers")){
            require(onlyKeys(source,"servers"),"PROXY_EXTRA");
            JSONArray list=source.optJSONArray("servers");require(list!=null&&list.length()==1,"MULTI_ENDPOINT");source=list.getJSONObject(0);
            if(source.has("users")){
                require(onlyKeys(source,"address","port","users"),"PROXY_EXTRA");
                JSONArray users=source.optJSONArray("users");require(users!=null&&users.length()==1,"MULTI_USER");
                JSONObject user=users.getJSONObject(0);require(onlyKeys(user,"user","pass"),"PROXY_EXTRA");
                source=new JSONObject().put("address",source.getString("address")).put("port",source.get("port"))
                    .put("user",user.getString("user")).put("pass",user.getString("pass"));
            }
        }
        require(onlyKeys(source,"address","port","user","pass"),"PROXY_EXTRA");
        String host=strictString(source,"address","");int port=simplePort(source,"port");
        require(!host.isEmpty()&&host.length()<=253&&!host.matches("(?s).*[\\s\\p{Cntrl}].*")&&!host.contains("/")&&!host.contains("@"),"ENDPOINT");
        JSONObject settings=new JSONObject().put("address",host).put("port",port);
        proxyCredentials(settings,protocol,strictString(source,"user",""),strictString(source,"pass",""));
        JSONObject stream=o.optJSONObject("streamSettings");
        require(!o.has("streamSettings")||stream!=null,"PROXY_EXTRA");
        if(stream==null)stream=new JSONObject();
        require(onlyKeys(stream,"network","security","tlsSettings")&&"tcp".equals(normalizeNetwork(strictString(stream,"network","tcp"))),"PROXY_EXTRA");
        String security=strictString(stream,"security","none");require(Arrays.asList("none","tls").contains(security),"SECURITY");
        boolean tls=security.equals("tls");require(!tls||protocol.equals("http"),"SECURITY");
        JSONObject t=stream.optJSONObject("tlsSettings");require(!stream.has("tlsSettings")||tls&&t!=null,"TLS_EXTRA");
        if(t==null)t=new JSONObject();
        require(onlyKeys(t,"serverName","alpn","allowInsecure","pinnedPeerCertSha256","verifyPeerCertByName"),"TLS_EXTRA");
        require(!strictBool(t,"allowInsecure",false)&&(!t.has("alpn")||http1Alpn(t.optJSONArray("alpn"))),"INSECURE_TLS");
        String sni=strictString(t,"serverName",""),pin=strictString(t,"pinnedPeerCertSha256","");
        require(!t.has("verifyPeerCertByName")||!pin.isEmpty()&&strictString(t,"verifyPeerCertByName","").equals(sni.isEmpty()?host:sni),"TLS_EXTRA");
        String finalSni=sni.isEmpty()?host:sni;
        require(!tls||!finalSni.isEmpty()&&finalSni.length()<=253&&!finalSni.matches("(?s).*[\\s\\p{Cntrl}].*")&&!finalSni.contains("/")&&!finalSni.contains("@"),"TLS_EXTRA");
        JSONObject canonical=new JSONObject().put("protocol",protocol).put("settings",settings)
            .put("streamSettings",simpleStream(tls,host,sni,pin));
        if(o.has("tag"))canonical.put("tag",strictString(o,"tag",""));
        String label=displayName(name);if(label.isEmpty())label=displayName(o.optString("tag",host));if(label.isEmpty())label=host;
        return new Profile(label,protocol.equals("http")?"HTTP CONNECT / TCP / "+(tls?"TLS":"NONE")+" · без UDP":"SOCKS5 / TCP · UDP зависит от сервера",canonical);
    }

    private static String decode64(String value) {
        // Normalize alphabets before strict decoding. Android's permissive
        // standard decoder can discard '-'/'_' instead of rejecting URL-safe data.
        String normalized=value.replaceAll("\\s+","").replace('-','+').replace('_','/');
        require(normalized.matches("[A-Za-z0-9+/]*={0,2}"),"BASE64");
        int remainder=normalized.length()%4;
        if(remainder==1)throw new Rejected("BASE64");
        if(remainder!=0)normalized+=remainder==2?"==":"=";
        byte[] raw=java.util.Base64.getDecoder().decode(normalized);
        try{
            return StandardCharsets.UTF_8.newDecoder().decode(java.nio.ByteBuffer.wrap(raw)).toString();
        }catch(java.nio.charset.CharacterCodingException e){throw new Rejected("BASE64_UTF8");}
    }
    private static String normalizeNetwork(String type){
        type=type.trim().toLowerCase(Locale.ROOT);
        if(type.isEmpty()||"raw".equals(type))return "tcp";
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
        } else if("httpupgrade".equals(type)){
            JSONObject http=new JSONObject().put("path",path.isEmpty()?"/":path);
            if(!host.isEmpty())http.put("host",host);
            stream.put("httpupgradeSettings",http);
        } else if("grpc".equals(type)){
            // Empty serviceName is an actual valid legacy gRPC path, not an invented value.
            stream.put("grpcSettings",new JSONObject().put("serviceName",service).put("multiMode","multi".equals(mode)));
        } else require("tcp".equals(type),"TRANSPORT");
    }
    private static Profile parseVmess(String text) throws Exception {
        JSONObject j=new JSONObject(decode64(text.substring(8)));
        require(j.optInt("aid",0)==0,"ALTER_ID");
        require(!yes(j.optString("allowInsecure","0"))&&!yes(j.optString("insecure","0")),"INSECURE_TLS");
        String host=j.optString("add"),type=normalizeNetwork(j.optString("net","tcp"));
        String sec=j.optString("tls","");if(sec.isEmpty())sec="none";
        require(Arrays.asList("none","tls").contains(sec),"SECURITY");
        if("tcp".equals(type))require(Arrays.asList("","none").contains(j.optString("type")),"TCP_HEADER");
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
        String name=providerName(u);
        require(u.getQueryParameter("plugin")==null||u.getQueryParameter("plugin").isEmpty(),"SS_PLUGIN");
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
        if(scheme!=null&&Arrays.asList("socks","socks5","http","https","https-proxy").contains(scheme.toLowerCase(Locale.ROOT)))return parseSimpleUri(uri);
        require(scheme!=null&&Arrays.asList("vless","trojan","hy2","hysteria2").contains(scheme.toLowerCase(Locale.ROOT)),"PROTOCOL");
        int port=uri.getPort();
        require(host!=null&&!host.isEmpty()&&port>0&&port<=65535,"ENDPOINT");
        String user=uri.getUserInfo();
        require(user!=null&&!user.isEmpty(),"CREDENTIAL");
        JSONObject out=new JSONObject(), settings=new JSONObject(), stream=new JSONObject();
        settings.put("address",host).put("port",port);
        if("vless".equalsIgnoreCase(scheme)||"trojan".equalsIgnoreCase(scheme)) {
            boolean vless="vless".equalsIgnoreCase(scheme);
            require(!yes(q(uri,"allowInsecure","0"))&&!yes(q(uri,"insecure","0")),"INSECURE_TLS");
            String type=normalizeNetwork(q(uri,"type","tcp")),security=alias(uri,vless?"none":"tls","security").trim().toLowerCase(Locale.ROOT);
            require(Arrays.asList("none","tls","reality").contains(security),"SECURITY");
            out.put("protocol",vless?"vless":"trojan");
            if(vless){String id=user;validateVlessId(id);settings.put("id",id).put("encryption",alias(uri,"none","encryption"));}
            else {require(!"none".equals(security));settings.put("password",user);}
            String flow=q(uri,"flow","");
            if(!flow.isEmpty()){require(vless);settings.put("flow",flow);}
            stream.put("network",type).put("security",security);
            setTransport(stream,type,q(uri,"path",""),q(uri,"host",""),q(uri,"mode","").toLowerCase(Locale.ROOT),alias(uri,"","serviceName","service_name"),q(uri,"extra",""));
            if("tcp".equals(type))require("none".equalsIgnoreCase(alias(uri,"none","headerType")),"TCP_HEADER");
            if("reality".equals(security)) {
                String key=alias(uri,"","pbk","password","publicKey"),sni=alias(uri,host,"sni","serverName","servername");
                require(!key.isEmpty(),"REALITY_KEY");require(!sni.isEmpty(),"REALITY_SNI");
                JSONObject reality=new JSONObject().put("password",key).put("serverName",sni)
                    .put("fingerprint",alias(uri,"chrome","fp")).put("shortId",q(uri,"sid",""));
                String spider=q(uri,"spx","");
                if(!spider.isEmpty())reality.put("spiderX",spider);
                stream.put("realitySettings",reality);
            } else if("tls".equals(security)) {
                JSONObject tls=new JSONObject().put("serverName",alias(uri,host,"sni","serverName","servername"));
                String fp=q(uri,"fp","");
                if(!fp.isEmpty())tls.put("fingerprint",fp);
                String alpn=q(uri,"alpn","");
                if(!alpn.isEmpty())tls.put("alpn",new JSONArray(Arrays.asList(alpn.split(","))));
                String pin=pin(uri);
                if(!pin.isEmpty())tls.put("pinnedPeerCertSha256",pin);
                stream.put("tlsSettings",tls);
            }
        } else if("hy2".equalsIgnoreCase(scheme)||"hysteria2".equalsIgnoreCase(scheme)) {
            require(!yes(q(uri,"insecure","0"))&&!yes(q(uri,"allowInsecure","0")),"INSECURE_TLS");
            require(q(uri,"obfs","").isEmpty(),"HY2_OBFS");
            out.put("protocol","hysteria");
            settings.put("version",2);
            stream.put("network","hysteria").put("security","tls")
                .put("hysteriaSettings",new JSONObject().put("version",2).put("auth",user));
            JSONObject tls=new JSONObject().put("serverName",alias(uri,host,"sni","serverName","servername"));
            String pin=pin(uri);
            if(!pin.isEmpty())tls.put("pinnedPeerCertSha256",pin);
            stream.put("tlsSettings",tls);
        } else throw new Rejected("PROTOCOL");
        out.put("settings",settings).put("streamSettings",stream);
        return validateOutbound(out,providerName(uri));
    }
    private static Profile validateOutbound(JSONObject o,String name) throws Exception {return validateOutbound(o,name,false);}
    private static Profile validateOutbound(JSONObject o,String name,boolean validatedChain) throws Exception {
        String protocol=o.optString("protocol");
        require(supported(protocol),"PROTOCOL");
        if(simpleProxy(protocol)){require(!validatedChain,"CHAIN_PROTOCOL");return validateSimpleProxy(o,name);}
        JSONObject settings=o.getJSONObject("settings");
        if(Arrays.asList("vless","vmess").contains(protocol)&&settings.has("vnext")) {
            JSONArray next=settings.getJSONArray("vnext");
            require(next.length()==1,"MULTI_ENDPOINT");
            JSONObject server=next.getJSONObject(0);
            JSONArray users=server.getJSONArray("users");
            require(users.length()==1,"MULTI_USER");
            JSONObject flat=new JSONObject(users.getJSONObject(0).toString());
            flat.put("address",server.getString("address")).put("port",server.getInt("port"));
            o.put("settings",flat); settings=flat;
        }
        if(Arrays.asList("trojan","shadowsocks").contains(protocol)&&settings.has("servers")) {
            JSONArray servers=settings.getJSONArray("servers");require(servers.length()==1,"MULTI_ENDPOINT");
            settings=new JSONObject(servers.getJSONObject(0).toString());o.put("settings",settings);
        }
        String host=settings.optString("address");
        int port=settings.optInt("port",-1);
        require(!host.isEmpty()&&port>0&&port<=65535,"ENDPOINT");
        JSONObject stream=o.optJSONObject("streamSettings");
        if(stream==null){stream=new JSONObject().put("network","tcp").put("security","none");o.put("streamSettings",stream);}
        String network=normalizeNetwork(stream.optString("method",stream.optString("network","tcp"))),security=stream.optString("security","none");
        if(stream.has("method")&&stream.has("network"))require(network.equals(normalizeNetwork(stream.optString("network"))));
        stream.remove("method");stream.put("network",network).put("security",security);
        require(Arrays.asList("tcp","xhttp","ws","grpc","httpupgrade","hysteria").contains(network),"TRANSPORT");
        require(Arrays.asList("none","tls","reality").contains(security),"SECURITY");
        if("reality".equals(security))require(Arrays.asList("tcp","xhttp","grpc").contains(network),"SECURITY_TRANSPORT");
        if(!"hysteria".equals(protocol))require(!"hysteria".equals(network),"TRANSPORT");
        if("vless".equals(protocol)||"vmess".equals(protocol)){
            if("vless".equals(protocol))validateVlessId(settings.getString("id"));else UUID.fromString(settings.getString("id"));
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
            require(!yes(tls.optString("allowInsecure","0")),"INSECURE_TLS");
            if(tls.optString("serverName").isEmpty())tls.put("serverName",host);
        }
        if("reality".equals(security)) {
            JSONObject r=stream.getJSONObject("realitySettings");
            if(!r.has("password")&&r.has("publicKey")){r.put("password",r.getString("publicKey"));r.remove("publicKey");}
            require(!r.optString("password").isEmpty(),"REALITY_KEY");
            require(!r.optString("serverName").isEmpty(),"REALITY_SNI");
        }
        // Never import routing, arbitrary inbounds or other outbound protocols.
        require(!stream.has("address")&&!stream.has("port"),"ENDPOINT_OVERRIDE");
        if(o.has("proxySettings"))throw new Rejected("CHAIN");
        JSONObject sockopt=stream.optJSONObject("sockopt");
        if(sockopt!=null&&!sockopt.optString("dialerProxy","").isEmpty()&&!validatedChain) throw new Rejected("CHAIN_REFERENCE");
        if(name==null||name.trim().isEmpty())name=o.optString("tag",host);
        if(name.isEmpty())name=host;
        String label="hysteria".equals(protocol)?"Hysteria2":"shadowsocks".equals(protocol)?"Shadowsocks":"trojan".equals(protocol)?"Trojan":"vmess".equals(protocol)?"VMess":"VLESS";
        return new Profile(displayName(name).isEmpty()?displayName(host):displayName(name),
            label+" / "+network.toUpperCase(Locale.ROOT)+" / "+security.toUpperCase(Locale.ROOT),o);
    }
}

