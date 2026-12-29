package org.vento.xraylab;

import android.content.ContentResolver;
import android.net.Uri;
import java.io.*;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.charset.CodingErrorAction;

// SAF grants only temporary read access to a user-selected document.
// Neither the URI nor the raw file content is persisted or logged.
final class TestLocalFile {
    static final class InvalidFile extends IOException {}
    private TestLocalFile(){}
    static String read(ContentResolver resolver,Uri uri)throws IOException{
        if(uri==null||!"content".equals(uri.getScheme()))throw new InvalidFile();
        try(InputStream input=resolver.openInputStream(uri)){
            if(input==null)throw new IOException();
            return readText(input);
        }
    }
    static String readText(InputStream input)throws IOException{
        ByteArrayOutputStream out=new ByteArrayOutputStream();
        byte[] buffer=new byte[8192];
        int n;
        while((n=input.read(buffer))!=-1){
            if(Thread.currentThread().isInterrupted())throw new InterruptedIOException();
            if(n>TestProfiles.MAX_INPUT-out.size())throw new InvalidFile();
            out.write(buffer,0,n);
        }
        String text;
        try{
            text=StandardCharsets.UTF_8.newDecoder()
                .onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT)
                .decode(ByteBuffer.wrap(out.toByteArray())).toString();
        }catch(java.nio.charset.CharacterCodingException e){throw new InvalidFile();}
        if(text.startsWith("\uFEFF"))text=text.substring(1);
        text=text.trim();
        if(text.isEmpty()||text.indexOf('\0')>=0)throw new InvalidFile();
        String first=text.split("\r?\n",2)[0];
        if((first.regionMatches(true,0,"https://",0,8)||first.regionMatches(true,0,"http://",0,7))&&
            !TestProfiles.explicitHttpsProxy(first)&&!TestProfiles.explicitPlainHttpProxy(first))
            throw new InvalidFile();
        return text;
    }
}

