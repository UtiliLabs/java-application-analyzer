package io.javaapplicationanalyzer.analysis;

import javax.tools.ToolProvider;
import io.javaapplicationanalyzer.analysis.syntax.ParserAdapter;
import io.javaapplicationanalyzer.analysis.syntax.Syntax.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.net.URLClassLoader;
import java.net.URL;
import java.util.*;

/** Compile and execute only a purpose-built fixture, never the analysed user's code. */
public final class SyntaxSemanticProbeTest {
    private static int checks;
    private static void check(boolean value,String reason){if(!value)throw new AssertionError(reason);checks++;}
    private static String execute(Path folder,String source,String release)throws Exception{
        Files.createDirectories(folder);Path file=folder.resolve("ProjectionProbe.java");Files.write(file,source.getBytes(StandardCharsets.UTF_8));
        int status=ToolProvider.getSystemJavaCompiler().run(null,null,null,"--release",release,"-encoding","UTF-8","-d",folder.toString(),file.toString());check(status==0,"compilation release "+release);
        try(URLClassLoader loader=new URLClassLoader(new URL[]{folder.toUri().toURL()},null)){
            return (String)Class.forName("ProjectionProbe",true,loader).getMethod("probe").invoke(null);
        }
    }
    public static void main(String[] args)throws Exception{
        String source="public class ProjectionProbe {\n"
            +" Object value; int calls; boolean guard(String s){calls++;return !s.isEmpty();}\n"
            +" int member(){if(this.value instanceof String s){return s.length();}return -1;}\n"
            +" int guarded(Object x){if(x instanceof String s && guard(s)){return s.length();}return -1;}\n"
            +" int selector(int x){calls++;return x;}\n"
            +" int assign(int x){int y=0; y=switch(selector(x)){case 1 -> 2;default -> 3;};return y;}\n"
            +" public static String probe(){ProjectionProbe p=new ProjectionProbe();p.value=\"abc\";int a=p.member();p.value=null;int b=p.member();int c=p.guarded(\"abc\");int d=p.guarded(\"\");int e=p.guarded(4);int f=p.guarded(null);int g=p.assign(1);int h=p.assign(2);return a+\",\"+b+\",\"+c+\",\"+d+\",\"+e+\",\"+f+\",\"+g+\",\"+h+\",\"+p.calls;}\n"
            +"}\n";
        Path temp=Files.createTempDirectory("jaa-projection-semantics-");
        try{
            CompilationUnitTree parsed=ParserAdapter.parse(source);
            String expected="3,-1,3,-1,-1,-1,2,3,4";
            String nativeValue=execute(temp.resolve("native"),source,"21");
            check(expected.equals(nativeValue),"independent native fixture oracle");
            Map<String,Long> calls=new HashMap<>();
            new TreeScanner<Void,Void>(){@Override public Void visitMethodInvocation(MethodInvocationTree m,Void v){calls.put(m.toString(),m.line());return super.visitMethodInvocation(m,v);}}.scan(parsed,null);
            check(Long.valueOf(4).equals(calls.get("guard(s)")),"guard source location");
            check(Long.valueOf(6).equals(calls.get("selector(x)")),"selector source location");
            check(parsed.getTypeDecls().size()==1,"modern declarations preserved");
            System.out.println("Native fixture="+nativeValue+"; adapter structure checks: "+checks+" passed (not a semantic execution of the adapter)");
        }finally{try(java.util.stream.Stream<Path> walk=Files.walk(temp)){for(Path p:walk.sorted(Comparator.reverseOrder()).toArray(Path[]::new))Files.deleteIfExists(p);}}
    }
}
