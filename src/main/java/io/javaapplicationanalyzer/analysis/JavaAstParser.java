package io.javaapplicationanalyzer.analysis;

import io.javaapplicationanalyzer.analysis.syntax.Syntax.*;
import io.javaapplicationanalyzer.analysis.syntax.ParserAdapter;
import io.javaapplicationanalyzer.model.SourceFile;
import java.io.*;
import java.util.*;

/** Single parser boundary. Source is read only, never compiled or executed. */
final class JavaAstParser {
    private JavaAstParser(){}
    static final class Parsed {
        final CompilationUnitTree tree;
        Parsed(CompilationUnitTree tree){this.tree=tree;}
        long line(Tree node){return node.line();}
    }
    interface Decoder { String decode(byte[] bytes,String relativePath)throws IOException; }

    static List<Parsed> parse(SourceFile file,long maxFileBytes,Decoder decoder)throws IOException{
        ByteArrayOutputStream bytes=new ByteArrayOutputStream();
        try(InputStream in=file.open()){byte[] b=new byte[8192];int n;while((n=in.read(b))!=-1){if(bytes.size()+n>maxFileBytes)throw new IOException("size");bytes.write(b,0,n);}}
        String text=decoder.decode(bytes.toByteArray(),file.relativePath);String input=text.startsWith("\uFEFF")?text.substring(1):text;
        return Collections.singletonList(new Parsed(ParserAdapter.parse(input)));
    }
}
