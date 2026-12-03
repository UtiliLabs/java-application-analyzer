package io.javaapplicationanalyzer.cli;

import java.io.*;
import java.nio.charset.*;
import java.util.*;

/** 콘솔 출력 전용 문자셋 정책. 입력 파일/산출물의 문자셋에는 영향을 주지 않는다. */
final class ConsoleOutput {
    private ConsoleOutput() { }
    interface Command { int run(String[] args, PrintWriter out, PrintWriter err); }

    /** AUTO는 JVM이 각 표준 스트림에 이미 선택한 인코딩을 그대로 활용한다.
     *  PrintStream에 다시 UTF-8 바이트를 쓰면 Windows 코드페이지 및 리다이렉션의 선택을 무시하게 된다.
     */
    static PrintWriter writer(PrintStream stream, Charset explicit) {
        if (explicit != null) return new PrintWriter(new OutputStreamWriter(stream, explicit), true);
        return new PrintWriter(new Writer() {
            @Override public void write(char[] chars, int start, int length) { stream.print(new String(chars, start, length)); }
            @Override public void flush() { stream.flush(); }
            @Override public void close() { flush(); } // JVM 표준 스트림 소유권은 호출자에게 있다.
        }, true);
    }

    /** JVM의 스트림 인코딩이 한글을 표현할 수 없는 경우 UTF-8로 보존한다.
     * Java 8/11의 sun.* 속성, 현대 JDK의 stdout/stderr.encoding, 기본 문자셋 순으로 확인한다.
     * 실제 수신 프로그램이 다른 문자셋을 요구할 때만 명시 옵션을 사용한다.
     */
    static Charset fallback(boolean error) {
        String name=System.getProperty(error?"stderr.encoding":"stdout.encoding");
        if(name==null)name=System.getProperty(error?"sun.stderr.encoding":"sun.stdout.encoding");
        Charset charset=Charset.defaultCharset();
        if(name!=null)try{charset=Charset.forName(name);}catch(IllegalArgumentException ignored){/* 알 수 없는 설정은 JVM 기본값 확인 */}
        return charset.newEncoder().canEncode("한글")?null:StandardCharsets.UTF_8;
    }
    /** 독립 명령에도 동일한 옵션을 적용하고 분석 CLI에는 콘솔 옵션을 전달하지 않는다. */
    static int run(String[] args, Command command) {
        PrintWriter out = writer(System.out, fallback(false)), err = writer(System.err, fallback(true));
        List<String> remaining = new ArrayList<>(); Charset explicit = null; boolean seen = false;
        try { args = CliOptions.normalize(args); }
        catch (IllegalArgumentException ex) { err.println("JAA_INPUT: "+ex.getMessage()+" --help 참조."); return 2; }
        try {
            for (int i = 0; i < args.length; i++) {
                String arg = args[i];
                if (!"--console-encoding".equals(arg)) { remaining.add(arg); continue; }
                if (seen || i + 1 == args.length) throw new IllegalArgumentException();
                seen = true;
                String value = args[++i].toUpperCase(Locale.ROOT);
                if ("AUTO".equals(value)) continue;
                if (!Arrays.asList("UTF-8", "MS949", "EUC-KR").contains(value)) throw new IllegalArgumentException();
                explicit = Charset.forName(value);
            }
        } catch (IllegalArgumentException ex) {
            err.println("JAA_CONSOLE_ENCODING: --console-encoding AUTO|UTF-8|MS949|EUC-KR"); return 2;
        }
        out = writer(System.out, explicit==null?fallback(false):explicit); err = writer(System.err, explicit==null?fallback(true):explicit);
        try { return command.run(remaining.toArray(new String[0]), out, err); }
        finally { out.flush(); err.flush(); }
    }
}
