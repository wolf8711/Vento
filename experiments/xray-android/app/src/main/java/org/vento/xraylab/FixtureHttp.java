package org.vento.xraylab;

import java.io.*;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Locale;

/** Real HTTP framing: require success, Content-Length and every response byte.
 * Waiting for EOF after a complete response incorrectly tests the peer's
 * connection shutdown, not whether the HTTP transaction finished. */
final class FixtureHttp {
    static void requireResponse(InputStream input,String expected)throws IOException {
        ByteArrayOutputStream header=new ByteArrayOutputStream();
        int tail=0;
        while(header.size()<8192){
            int b=input.read();
            if(b<0)throw new EOFException("Fixture closed before HTTP headers");
            header.write(b);
            tail=(tail<<8)|b;
            if(tail==0x0d0a0d0a)break;
        }
        if(tail!=0x0d0a0d0a)throw new IOException("Fixture headers too large");
        String[] lines=header.toString("US-ASCII").split("\\r\\n");
        if(!lines[0].startsWith("HTTP/1.0 200 "))throw new IOException("Wrong fixture HTTP status");
        int length=-1;
        for(String line:lines){
            if(line.toLowerCase(Locale.ROOT).startsWith("content-length:")){
                if(length!=-1)throw new IOException("Duplicate Content-Length");
                try{length=Integer.parseInt(line.substring(15).trim());}
                catch(NumberFormatException e){throw new IOException("Invalid Content-Length",e);}
            }
        }
        byte[] wanted=expected.getBytes(StandardCharsets.US_ASCII);
        if(length!=wanted.length)throw new IOException("Incorrect fixture Content-Length: "+length);
        byte[] body=new byte[length];
        new DataInputStream(input).readFully(body);
        if(!Arrays.equals(body,wanted))throw new IOException("Wrong fixture response body");
    }
}
