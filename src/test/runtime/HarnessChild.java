import java.io.PrintStream;
import java.lang.reflect.InvocationTargetException;
import java.util.Arrays;

/** 테스트 JVM과 부모 하네스 사이의 문자 통신은 UTF-8로 고정한다. */
public final class HarnessChild {
    public static void main(String[] args) throws Throwable {
        System.setOut(new PrintStream(System.out, true, "UTF-8"));
        System.setErr(new PrintStream(System.err, true, "UTF-8"));
        try {
            Class.forName(args[0]).getMethod("main", String[].class)
                .invoke(null, (Object) Arrays.copyOfRange(args, 1, args.length));
        } catch (InvocationTargetException ex) { throw ex.getCause(); }
    }
}
