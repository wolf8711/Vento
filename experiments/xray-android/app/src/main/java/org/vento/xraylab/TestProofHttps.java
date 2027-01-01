package org.vento.xraylab;

import java.io.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.security.cert.Certificate;
import java.util.*;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.zip.GZIPInputStream;
import javax.net.ssl.*;

/** Minimal GET/HEAD HTTP/1.1 over a witnessed numeric TCP socket. Avoid
 * Network.openConnection's implicit Android DNS and connection fallback.
 * Standard TLS trust and hostname verification, no automatic redirects,
 * no persistence or connection pooling. Provider redirect checks remain
 * in the existing subscription caller. */
final class TestProofHttps extends HttpsURLConnection {
    private static final int HEADER_LIMIT=32768,LINE_LIMIT=8192,REQUEST_LIMIT=16384;
    private static final long BODY_LIMIT=8L*1024*1024;
    /** A transport interruption before HTTP; only the health caller may retry. */
    static final class BeforeRequestTlsTransport extends IOException {
        BeforeRequestTlsTransport(Throwable cause){super("Protected TLS transport interrupted before request",cause);}
    }
    static boolean retryableTlsTransport(Throwable error){
        boolean transport=false;
        for(int i=0;i<8&&error!=null;i++,error=error.getCause()){
            // A trust, certificate, protocol or cancellation failure must never
            // be reclassified just because it has a nested socket exception.
            if(error instanceof SSLHandshakeException || error instanceof SSLPeerUnverifiedException
                || error instanceof SSLProtocolException || error instanceof java.security.cert.CertificateException
                || error instanceof java.util.concurrent.CancellationException || error instanceof InterruptedException)
                return false;
            if(error instanceof java.net.SocketTimeoutException || error instanceof java.net.SocketException
                || error instanceof java.io.EOFException)transport=true;
        }
        return error==null&&transport;
    }
    private final TestVpnProof proof;
    private final AtomicBoolean ended=new AtomicBoolean();
    private volatile Socket raw;
    private volatile SSLSocket tls;
    private volatile SSLSession session;
    private volatile InputStream body;
    private final LinkedHashMap<String,String> headers=new LinkedHashMap<>();
    TestProofHttps(TestVpnProof proof,URL url)throws IOException{
        super(url);this.proof=proof;
        if(!"https".equals(url.getProtocol())||url.getUserInfo()!=null||url.getHost().isEmpty())
            throw new IOException("HTTPS proof URL");
        setInstanceFollowRedirects(false);
    }
    private void check()throws IOException{proof.requireCurrent();if(ended.get())throw new IOException("HTTPS cancelled");}
    @Override public boolean usingProxy(){return false;}
    @Override public void disconnect(){
        ended.set(true);closeAttempt();
    }
    private void closeAttempt(){
        SSLSocket s=tls;tls=null;if(s!=null)try{s.close();}catch(IOException ignored){}
        Socket r=raw;raw=null;if(r!=null)try{r.close();}catch(IOException ignored){}
    }
    private static String asciiHost(String host)throws IOException{
        try{
            if(host.startsWith("[")&&host.endsWith("]"))host=host.substring(1,host.length()-1);
            if(host.indexOf('%')>=0)throw new IllegalArgumentException();
            if(android.net.InetAddresses.isNumericAddress(host))return host;
            return IDN.toASCII(host,IDN.USE_STD3_ASCII_RULES);
        }catch(Exception e){throw new IOException("HTTPS host");}
    }
    private static boolean wireText(String s){
        for(int i=0;i<s.length();i++){char c=s.charAt(i);if(c<32||c>126)return false;}return true;
    }
    private void writeRequest(OutputStream out,String host,int port)throws IOException{
        String path;
        try{
            URI uri=url.toURI();path=uri.getRawPath();
            if(path==null||path.isEmpty())path="/";
            if(uri.getRawQuery()!=null)path+="?"+uri.getRawQuery();
        }catch(URISyntaxException e){throw new IOException("HTTPS path");}
        if(!wireText(path)||path.indexOf(' ')>=0||!path.startsWith("/"))throw new IOException("HTTPS path");
        String authority=host.contains(":")?"["+host+"]":host;
        if(port!=443)authority+=":"+port;
        StringBuilder request=new StringBuilder(getRequestMethod()+" "+path+" HTTP/1.1\r\nHost: "+authority
            +"\r\nConnection: close\r\nAccept-Encoding: identity\r\n");
        for(Map.Entry<String,List<String>> h:getRequestProperties().entrySet()){
            String key=h.getKey();
            if(key==null||!key.matches("[A-Za-z0-9!#$%&'*+.^_`|~-]{1,128}"))
                throw new IOException("HTTPS header");
            if(key.equalsIgnoreCase("host")||key.equalsIgnoreCase("connection")||key.equalsIgnoreCase("accept-encoding")||
                key.equalsIgnoreCase("proxy-authorization")||key.equalsIgnoreCase("transfer-encoding")||key.equalsIgnoreCase("content-length"))
                throw new IOException("Forbidden HTTPS header");
            for(String value:h.getValue()){
                if(value==null||!wireText(value)||value.length()>4096)throw new IOException("HTTPS header");
                request.append(key).append(": ").append(value).append("\r\n");
                if(request.length()>REQUEST_LIMIT)throw new IOException("HTTPS request size");
            }
        }
        request.append("\r\n");if(request.length()>REQUEST_LIMIT)throw new IOException("HTTPS request size");
        check();out.write(request.toString().getBytes(StandardCharsets.US_ASCII));out.flush();
    }
    private static String line(InputStream in,int max)throws IOException{
        ByteArrayOutputStream bytes=new ByteArrayOutputStream();
        while(bytes.size()<=max){
            int x=in.read();
            if(x<0)throw new EOFException("HTTPS line");
            if(x==13){if(in.read()!=10)throw new IOException("HTTPS line");return bytes.toString("ISO-8859-1");}
            if(x==10||x<32&&x!=9||x==127)throw new IOException("HTTPS line");
            bytes.write(x);
        }
        throw new IOException("HTTPS line limit");
    }
    private int readHead(InputStream in)throws IOException{
        String start=line(in,LINE_LIMIT);
        if(!start.matches("HTTP/1\\.[01] [1-5][0-9][0-9]( .*)?"))throw new IOException("HTTPS status");
        int code=Integer.parseInt(start.substring(9,12));responseMessage=start.length()>13?start.substring(13):"";
        headers.clear();int total=start.length();
        for(int i=0;i<100;i++){
            String h=line(in,LINE_LIMIT);total+=h.length()+2;
            if(total>HEADER_LIMIT)throw new IOException("HTTPS header limit");
            if(h.isEmpty())return code;
            int colon=h.indexOf(':');if(colon<1)throw new IOException("HTTPS header");
            String key=h.substring(0,colon).toLowerCase(Locale.ROOT),value=h.substring(colon+1).trim();
            if(!key.matches("[a-z0-9!#$%&'*+.^_`|~-]{1,128}"))throw new IOException("HTTPS header");
            String old=headers.get(key);
            // Reject ambiguous framing, redirect and provider identity headers.
            if(old!=null){
                if(key.equals("set-cookie"))continue; // never store cookies
                if(!old.equals(value)){
                    if(key.equals("content-length")||key.equals("transfer-encoding")||key.equals("content-encoding")||key.equals("location")||key.startsWith("x-hwid")||key.equals("subscription-userinfo")||key.equals("announce")||key.equals("sub-info-text"))throw new IOException("Ambiguous HTTPS header");
                    headers.put(key,old+", "+value);
                }
            }else headers.put(key,value);
        }
        throw new IOException("HTTPS header count");
    }
    private InputStream body(InputStream in,int code)throws IOException{
        if("HEAD".equals(getRequestMethod())||code==204||code==304)return new ByteArrayInputStream(new byte[0]);
        String transfer=headers.get("transfer-encoding"),length=headers.get("content-length");
        if(transfer!=null&&length!=null)throw new IOException("Ambiguous HTTPS framing");
        InputStream b=in;
        if(transfer!=null){
            if(!"chunked".equalsIgnoreCase(transfer))throw new IOException("Unsupported HTTPS framing");
            b=new Chunked(in);
        }else if(length!=null){
            if(!length.matches("[0-9]{1,12}"))throw new IOException("HTTPS length");
            long len=Long.parseLong(length);if(len>BODY_LIMIT)throw new IOException("HTTPS length");
            b=new Fixed(in,len);
        }
        String encoding=headers.get("content-encoding");
        if(encoding!=null&&!encoding.equalsIgnoreCase("identity")){
            if(!encoding.equalsIgnoreCase("gzip"))throw new IOException("Unsupported HTTPS encoding");
            b=new GZIPInputStream(b);
        }
        final InputStream source=b;
        return new FilterInputStream(source){
            long total;
            @Override public int read()throws IOException{
                check();int n=in.read();if(n>=0&&++total>BODY_LIMIT)throw new IOException("HTTPS body limit");check();return n;
            }
            @Override public int read(byte[] b,int off,int len)throws IOException{
                check();int n=in.read(b,off,len);if(n>0&&(total+=n)>BODY_LIMIT)throw new IOException("HTTPS body limit");check();return n;
            }
        };
    }
    @Override public synchronized void connect()throws IOException{
        if(connected){check();return;}
        check();String method=getRequestMethod();
        if(!"GET".equals(method)&&!"HEAD".equals(method))throw new IOException("Unsupported HTTPS method");
        String host=asciiHost(url.getHost());int port=url.getPort()<0?443:url.getPort();
        if(port<1||port>65535)throw new IOException("HTTPS port");
        InetAddress[] addresses=proof.resolve(host);
        IOException failure=null;
        boolean onlyTlsTransport=true;
        long deadline=System.nanoTime()+java.util.concurrent.TimeUnit.MILLISECONDS.toNanos(
            getConnectTimeout()>0?Math.min(getConnectTimeout(),12000):5000);
        for(InetAddress address:addresses){
            check();
            long remain=java.util.concurrent.TimeUnit.NANOSECONDS.toMillis(deadline-System.nanoTime());
            if(remain<=0)break;
            String stage="tcp";
            try{
                Socket r=proof.socket();raw=r;check();
                r.connect(new InetSocketAddress(address,port),(int)Math.max(1,remain));
                stage="tls";
                check();int timeout=getReadTimeout()>0?Math.min(getReadTimeout(),12000):5000;
                r.setSoTimeout(timeout);
                SSLSocket s=(SSLSocket)getSSLSocketFactory().createSocket(r,host,port,true);tls=s;
                s.setSoTimeout(timeout);
                SSLParameters params=s.getSSLParameters();
                params.setEndpointIdentificationAlgorithm("HTTPS");
                try{params.setApplicationProtocols(new String[]{"http/1.1"});}catch(RuntimeException ignored){}
                s.setSSLParameters(params);check();s.startHandshake();
                session=s.getSession();
                if(session==null||!session.isValid())throw new SSLHandshakeException("TLS verification");
                stage="request";check();writeRequest(s.getOutputStream(),host,port);
                stage="response";InputStream in=new BufferedInputStream(s.getInputStream(),8192);
                int code=readHead(in);
                for(int hops=0;code>=100&&code<200&&hops<3;hops++){
                    if(code==101)throw new IOException("HTTPS protocol switch");
                    code=readHead(in);
                }
                if(code<200)throw new IOException("HTTPS status");
                check();body=body(in,code);responseCode=code;connected=true;return;
            }catch(IOException|RuntimeException e){
                // Only fixed stage/type labels. Never log destinations, exception
                // text, headers, provider IDs or credentials.
                TestDiagnostics.event("PROTECTED_HTTPS_FAILURE stage="+stage+" reason="+failureKind(e));
                closeAttempt();check();
                // Once any request could have been written, do not retry
                // another address with provider metadata. The caller can
                // deliberately initiate a new request under a new lease.
                if(session!=null)throw new IOException("Protected HTTPS failed",e);
                onlyTlsTransport=onlyTlsTransport&&"tls".equals(stage)&&retryableTlsTransport(e);
                failure=onlyTlsTransport?new BeforeRequestTlsTransport(e):new IOException("Protected HTTPS failed",e);
            }
        }
        throw failure==null?new IOException("Protected HTTPS route unavailable"):failure;
    }
    static String failureKind(Throwable error){
        Throwable e=error;
        for(int i=0;i<8&&e!=null;i++,e=e.getCause()){
            if(e instanceof java.net.SocketTimeoutException||e instanceof java.util.concurrent.TimeoutException)return "timeout";
            if(e instanceof javax.net.ssl.SSLHandshakeException)return "tls_handshake";
            if(e instanceof javax.net.ssl.SSLException)return "tls";
            if(e instanceof java.net.ConnectException)return "connect";
            if(e instanceof java.net.UnknownHostException)return "dns";
            if(e instanceof java.io.EOFException)return "eof";
            if(e instanceof java.util.concurrent.CancellationException||e instanceof InterruptedException)return "cancelled";
            if(e instanceof java.net.SocketException)return "socket";
        }
        return "other";
    }
    @Override public int getResponseCode()throws IOException{connect();return responseCode;}
    @Override public String getHeaderField(String name){
        if(name==null)return null;
        try{connect();return headers.get(name.toLowerCase(Locale.ROOT));}catch(IOException e){return null;}
    }
    @Override public InputStream getInputStream()throws IOException{
        connect();if(responseCode>=400)throw new IOException("HTTPS error");return body;
    }
    @Override public String getCipherSuite(){SSLSession s=session;return s==null?null:s.getCipherSuite();}
    @Override public Certificate[] getLocalCertificates(){SSLSession s=session;return s==null?null:s.getLocalCertificates();}
    @Override public Certificate[] getServerCertificates()throws SSLPeerUnverifiedException{
        SSLSession s=session;if(s==null)throw new SSLPeerUnverifiedException("TLS unavailable");return s.getPeerCertificates();
    }
    private static final class Fixed extends InputStream {
        final InputStream in;long left;
        Fixed(InputStream in,long left){this.in=in;this.left=left;}
        @Override public int read()throws IOException{byte[] b=new byte[1];return read(b,0,1)<0?-1:b[0]&255;}
        @Override public int read(byte[] b,int off,int len)throws IOException{
            if(len==0)return 0;if(left==0)return -1;
            int n=in.read(b,off,(int)Math.min(left,len));if(n<0)throw new EOFException("HTTPS truncated");
            left-=n;return n;
        }
    }
    private static final class Chunked extends InputStream {
        final InputStream in;long left,total;boolean finished,needCrlf;
        Chunked(InputStream in){this.in=in;}
        private void next()throws IOException{
            if(needCrlf){if(in.read()!=13||in.read()!=10)throw new IOException("HTTPS chunk CRLF");needCrlf=false;}
            String size=line(in,256);int semi=size.indexOf(';');if(semi>=0)size=size.substring(0,semi);
            if(!size.matches("[0-9A-Fa-f]{1,8}"))throw new IOException("HTTPS chunk size");
            left=Long.parseLong(size,16);if(left>BODY_LIMIT||total+left>BODY_LIMIT)throw new IOException("HTTPS chunk limit");
            if(left==0){
                int trailers=0;for(int i=0;i<32;i++){String l=line(in,LINE_LIMIT);trailers+=l.length();
                    if(trailers>HEADER_LIMIT)throw new IOException("HTTPS trailers");if(l.isEmpty()){finished=true;return;}}
                throw new IOException("HTTPS trailers");
            }
            total+=left;
        }
        @Override public int read()throws IOException{byte[] b=new byte[1];return read(b,0,1)<0?-1:b[0]&255;}
        @Override public int read(byte[] b,int off,int len)throws IOException{
            if(len==0)return 0;if(finished)return -1;
            if(left==0)next();if(finished)return -1;
            int n=in.read(b,off,(int)Math.min(left,len));if(n<0)throw new EOFException("HTTPS truncated chunk");
            left-=n;if(left==0)needCrlf=true;return n;
        }
    }
}
