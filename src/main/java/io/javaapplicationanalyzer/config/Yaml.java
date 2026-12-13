/* Copyright 2026 UtiliLabs. Licensed under Apache License 2.0.
 * JPK 제한 YAML 파서에서 이식; JAA 패키지명, 오류 안내 및 빈 맵 지원 수정. */
package io.javaapplicationanalyzer.config;

import java.nio.ByteBuffer;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 제한 YAML 파서·작성기(CFG-03, D-18, G-03, RX-06). Stage 0 PoC-D 검증 구현을 이식했다. 외부 라이브러리를 쓰지 않는다.
 *
 * <ul>
 *   <li>지원: block mapping/sequence(시퀀스 항목 안 mapping 포함), plain·'single'·"double" 스칼라, 주석(#), 스칼라만 담는
 *       한 줄 flow 목록 [a, "b"], literal 블록 {@code |}·{@code |-}(끝 줄바꿈 제거)·{@code |+}(끝 줄바꿈 유지).</li>
 *   <li>거부: anchor(&amp;)·alias(*)·tag(!)·merge(&lt;&lt;)·다중 문서(---, ...)·지시자(%)·complex key(?)·flow mapping({})·
 *       folded(&gt;)·탭 들여쓰기·중복 키·여러 줄 따옴표 스칼라·크기(1MiB)/깊이(32) 초과·잘못된 UTF-8·BOM 중복.</li>
 *   <li>값 타입: 따옴표 스칼라는 항상 문자열. plain은 true/false → Boolean, null/~ → null, 10진수 → Long/Double, 나머지는
 *       문자열(yes/no/on/off도 문자열: YAML 1.1 암시 변환 회피). 최종 타입 판단은 스키마가 한다.</li>
 *   <li>정규식은 작은따옴표로 쓰면 역슬래시를 그대로 둔다('\d{4}'). 큰따옴표에서는 역슬래시를 두 번 써야 한다("\\d{4}").</li>
 * </ul>
 * 오류는 줄·열과 오류 코드만 포함한다(설정 값·비밀 원문을 메시지에 넣지 않음). 결과의 경로별 위치를 함께 돌려준다.
 */
public final class Yaml {

    /** 입력 최대 크기(바이트) */
    public static final int MAX_BYTES = 1024 * 1024;
    /** 최대 중첩 깊이 */
    public static final int MAX_DEPTH = 32;

    /** 파싱 오류: 줄·열(1부터, 전체 입력 오류는 0)과 오류 코드 */
    public static final class YamlError extends RuntimeException {
        private static final long serialVersionUID = 1L;
        private final String code;
        private final int line;
        private final int col;

        YamlError(String code, int line, int col) {
            // 문자셋 오류는 원인과 해결 방법을 함께 안내한다(셸 리디렉션은 OS 문자셋·UTF-16으로 저장할 수 있음).
            super(code + " at " + line + ":" + col + ("INVALID_UTF8".equals(code)
                    ? " (the file is not UTF-8; save it as UTF-8, or use the JAA UTF-8 configuration template)" : ""));
            this.code = code;
            this.line = line;
            this.col = col;
        }

        /** @return 오류 코드(예: DUPLICATE_KEY) */
        public String code() {
            return code;
        }

        /** @return 줄(1부터) */
        public int line() {
            return line;
        }

        /** @return 열(1부터) */
        public int column() {
            return col;
        }
    }

    /** 파싱 결과: 루트 값과 경로(예: policy.actions.EMAIL, patterns[0].id)별 줄·열 */
    public static final class Document {
        private final Object root;
        private final Map<String, int[]> positions;

        Document(Object root, Map<String, int[]> positions) {
            this.root = root;
            this.positions = Collections.unmodifiableMap(positions);
        }

        /** @return 루트(Map, List, 스칼라 또는 null) */
        public Object root() {
            return root;
        }

        /** @return 경로의 {줄, 열}(없으면 null) */
        public int[] position(String path) {
            return positions.get(path);
        }
    }

    /** 의미 있는 한 줄(빈 줄·주석 줄 제외): 줄 번호, 들여쓰기, 내용 */
    private static final class Line {
        final int no;
        final int indent;
        final String text;

        Line(int no, int indent, String text) {
            this.no = no;
            this.indent = indent;
            this.text = text;
        }
    }

    private final List<Line> lines = new ArrayList<Line>();
    private final String[] raw;
    private final Map<String, int[]> positions = new LinkedHashMap<String, int[]>();
    private int idx;
    private final DataVisitor visitor;
    private final int[] lineOffsets;
    private final List<String> dataKeys;

    /** 업무 데이터 보호용 내부 콜백: 현재 키 계층과 원본 스칼라의 위치. 키 목록은 호출 중에만 유효하다. */
    public interface DataVisitor {
        void value(List<String> keys, int start, int end, boolean string, boolean plainString);
    }

    private final boolean exactNumbers;

    private Yaml(String src, DataVisitor visitor,boolean exactNumbers) {
        this.exactNumbers=exactNumbers;
        this.visitor = visitor;
        dataKeys = visitor == null ? null : new ArrayList<String>();
        raw = src.split("\n", -1);
        lineOffsets = visitor == null ? null : new int[raw.length];
        int offset = 0;
        for (int i = 0; i < raw.length; i++) {
            String l = raw[i];
            if (visitor != null) { lineOffsets[i] = offset; offset += l.length() + 1; }
            if (l.endsWith("\r")) {
                l = l.substring(0, l.length() - 1); // CRLF 허용
            }
            raw[i] = l;
            int ind = 0;
            while (ind < l.length() && l.charAt(ind) == ' ') {
                ind++;
            }
            if (ind < l.length() && l.charAt(ind) == '\t') {
                throw new YamlError("TAB_INDENT", i + 1, ind + 1); // 탭 들여쓰기 거부
            }
            String rest = l.substring(ind);
            if (rest.isEmpty() || rest.startsWith("#")) {
                continue; // 빈 줄·주석 줄
            }
            if (ind == 0 && (rest.startsWith("---") || rest.startsWith("...") || rest.startsWith("%"))) {
                throw new YamlError("MULTI_DOCUMENT_OR_DIRECTIVE", i + 1, 1);
            }
            lines.add(new Line(i + 1, ind, rest));
        }
    }

    /** UTF-8 바이트를 엄격하게 해석해 파싱한다(BOM 1개 허용, 잘못된 바이트는 오류). */
    public static Document parse(byte[] bytes) {
        return parse(bytes,false);
    }

    /** 명세의 숫자 제약을 부동소수점 반올림 없이 보존한다. */
    public static Document parseSpecification(byte[] bytes) {
        return parse(bytes,true);
    }

    private static Document parse(byte[] bytes,boolean exactNumbers) {
        if (bytes.length > MAX_BYTES) {
            throw new YamlError("TOO_LARGE", 0, 0);
        }
        int off = (bytes.length >= 3 && (bytes[0] & 0xff) == 0xEF && (bytes[1] & 0xff) == 0xBB
                && (bytes[2] & 0xff) == 0xBF) ? 3 : 0;
        java.nio.charset.CharsetDecoder decoder = StandardCharsets.UTF_8.newDecoder()
                .onMalformedInput(CodingErrorAction.REPORT).onUnmappableCharacter(CodingErrorAction.REPORT);
        ByteBuffer in = ByteBuffer.wrap(bytes, off, bytes.length - off);
        // UTF-8 해석 결과 문자 수는 바이트 수를 넘지 않는다.
        java.nio.CharBuffer out = java.nio.CharBuffer.allocate(bytes.length - off);
        java.nio.charset.CoderResult result = decoder.decode(in, out, true);
        if (!result.isError()) {
            result = decoder.flush(out);
        }
        if (result.isError()) {
            // 잘못된 첫 바이트의 줄 번호를 알려 준다(OS 문자셋·UTF-16으로 저장된 파일을 찾기 쉽게).
            int line = 1;
            for (int i = off; i < in.position(); i++) {
                line += bytes[i] == '\n' ? 1 : 0;
            }
            throw new YamlError("INVALID_UTF8", line, 1);
        }
        out.flip();
        return parse(out.toString(),null,exactNumbers);
    }

    /** 문자열을 파싱한다(BOM 문자 거부). */
    public static Document parse(String s) { return parse(s,null,false); }

    /** 기존 지원 YAML 문법으로 검증하면서 실제 값의 위치만 전달한다(업무 데이터 전용). */
    public static void visitData(String s, DataVisitor visitor) {
        if (visitor == null) { throw new IllegalArgumentException("visitor required"); }
        parse(s,visitor,false);
    }

    private static Document parse(String s,DataVisitor visitor,boolean exactNumbers) {
        if (s.length() > MAX_BYTES) {
            throw new YamlError("TOO_LARGE", 0, 0);
        }
        if (s.indexOf((char) 0xFEFF) >= 0) {
            throw new YamlError("EXTRA_BOM", 0, 0);
        }
        Yaml y = new Yaml(s,visitor,exactNumbers);
        if (y.lines.isEmpty()) {
            return new Document(null, y.positions);
        }
        if (y.lines.size() == 1 && y.lines.get(0).text.replaceFirst("\\s+#.*$", "").trim().equals("{}")) {
            // 문서 전체가 빈 매핑 하나({})이면 빈 설정이다(다른 도구가 만드는 흔한 빈 YAML 표기).
            return new Document(new LinkedHashMap<String, Object>(), y.positions);
        }
        Object root = y.parseBlock(y.lines.get(0).indent, 1, "");
        if (y.idx < y.lines.size()) {
            Line l = y.lines.get(y.idx);
            throw new YamlError("BAD_INDENT", l.no, l.indent + 1);
        }
        return new Document(root, y.positions);
    }

    private static String child(String path, String key) {
        return path.isEmpty() ? key : path + "." + key;
    }

    /** 같은 들여쓰기의 블록(mapping 또는 sequence)을 읽는다. */
    private Object parseBlock(int indent, int depth, String path) {
        if (depth > MAX_DEPTH) {
            Line l = lines.get(idx);
            throw new YamlError("TOO_DEEP", l.no, l.indent + 1);
        }
        Line first = lines.get(idx);
        if (first.text.startsWith("- ") || first.text.equals("-")) {
            return parseSeq(indent, depth, path);
        }
        return parseMap(indent, depth, path);
    }

    private List<Object> parseSeq(int indent, int depth, String path) {
        List<Object> out = new ArrayList<Object>();
        while (idx < lines.size()) {
            Line l = lines.get(idx);
            if (l.indent < indent) {
                break;
            }
            if (l.indent > indent) {
                throw new YamlError("BAD_SEQUENCE_ITEM", l.no, l.indent + 1);
            }
            // 같은 들여쓰기의 매핑 값 시퀀스가 끝나면 호출한 매핑이 다음 형제 키를 처리한다.
            // 루트 시퀀스 뒤의 잘못된 매핑은 parse()의 미소비 입력 검사에서 계속 거부한다.
            if (!(l.text.startsWith("- ") || l.text.equals("-"))) { break; }
            String itemPath = path + "[" + out.size() + "]";
            positions.put(itemPath, new int[] {l.no, l.indent + 1});
            String rest = l.text.equals("-") ? "" : l.text.substring(2);
            int lead = 0;
            while (lead < rest.length() && rest.charAt(lead) == ' ') {
                lead++;
            }
            rest = rest.substring(lead);
            int itemIndent = l.indent + 2 + lead;
            if (rest.isEmpty()) {
                idx++;
                out.add(nested(indent, depth, l, itemPath));
            } else if (looksLikeKey(rest)) {
                // "- key: value" → 시퀀스 항목 안 mapping: 같은 줄을 itemIndent 들여쓰기 mapping 첫 줄로 취급
                lines.set(idx, new Line(l.no, itemIndent, rest));
                out.add(parseMap(itemIndent, depth + 1, itemPath));
            } else {
                idx++;
                Object v = scalarOrFlow(rest, l.no, itemIndent + 1);
                if (visitor != null) { recordValue(rest, l.no, itemIndent, v); }
                out.add(v);
            }
        }
        return out;
    }

    private Map<String, Object> parseMap(int indent, int depth, String path) {
        Map<String, Object> out = new LinkedHashMap<String, Object>();
        while (idx < lines.size()) {
            Line l = lines.get(idx);
            if (l.indent < indent) {
                break;
            }
            if (l.indent > indent) {
                throw new YamlError("BAD_INDENT", l.no, l.indent + 1);
            }
            if (l.text.startsWith("- ")) {
                throw new YamlError("UNEXPECTED_SEQUENCE", l.no, l.indent + 1);
            }
            int colon = keyEnd(l);
            String key = key(l.text.substring(0, colon), l);
            if (key.equals("<<")) {
                throw new YamlError("MERGE_KEY_UNSUPPORTED", l.no, l.indent + 1);
            }
            if (out.containsKey(key)) {
                throw new YamlError("DUPLICATE_KEY", l.no, l.indent + 1); // 중복 키 거부(덮어쓰기 우회 방지)
            }
            String keyPath = child(path, key);
            positions.put(keyPath, new int[] {l.no, l.indent + 1});
            String rest = l.text.substring(colon + 1).trim();
            idx++;
            Object v;
            if (visitor != null) { dataKeys.add(key); }
            try {
                if (stripComment(rest).isEmpty()) {
                    v = nested(indent, depth, l, keyPath);
                } else if (rest.startsWith("|")) {
                    v = literalBlock(indent, l, rest);
                } else {
                    v = scalarOrFlow(rest, l.no, l.indent + colon + 2);
                    if (visitor != null) {
                        int col = colon + 1;
                        while (col < l.text.length() && l.text.charAt(col) <= ' ') { col++; }
                        recordValue(rest, l.no, l.indent + col, v);
                    }
                }
            } finally {
                if (visitor != null) { dataKeys.remove(dataKeys.size() - 1); }
            }
            out.put(key, v);
        }
        return out;
    }

    /** 값이 비어 있는 키/항목: 다음 줄이 더 깊으면 하위 블록, 아니면 null. */
    private Object nested(int indent, int depth, Line owner, String path) {
        if (idx < lines.size()) {
            Line n = lines.get(idx);
            boolean deeper = n.indent > indent;
            // 매핑 값으로 같은 들여쓰기의 시퀀스를 허용("key:\n- a" 형식)
            boolean sameIndentSeq = n.indent == indent && n.text.startsWith("- ") && !owner.text.startsWith("- ");
            if (deeper || sameIndentSeq) {
                return parseBlock(n.indent, depth + 1, path);
            }
        }
        return null;
    }

    /**
     * literal 블록: 다음 줄부터 더 깊게 들여쓴 원본 줄을 줄바꿈 포함 그대로 모은다. 기본(|)은 끝 줄바꿈 1개,
     * {@code |-}는 끝 줄바꿈 제거, {@code |+}는 끝 빈 줄 유지.
     */
    private Object literalBlock(int indent, Line owner, String header) {
        String h = stripComment(header);
        char chomp;
        if (h.equals("|")) {
            chomp = 'c';
        } else if (h.equals("|-")) {
            chomp = 's';
        } else if (h.equals("|+")) {
            chomp = 'k';
        } else {
            throw new YamlError("BLOCK_HEADER_UNSUPPORTED", owner.no, owner.indent + 1); // 들여쓰기 지시자 등
        }
        StringBuilder b = new StringBuilder();
        int blockIndent = -1;
        int lastConsumed = owner.no;
        for (int i = owner.no; i < raw.length; i++) {
            String l = raw[i];
            int ind = 0;
            while (ind < l.length() && l.charAt(ind) == ' ') {
                ind++;
            }
            boolean blank = ind == l.length();
            if (!blank && ind <= indent) {
                break;
            }
            if (!blank && blockIndent < 0) {
                blockIndent = ind;
            }
            if (!blank && ind < blockIndent) {
                throw new YamlError("BAD_INDENT", i + 1, ind + 1);
            }
            if (!blank && l.indexOf('\t', 0) >= 0 && l.indexOf('\t') < blockIndent) {
                throw new YamlError("TAB_INDENT", i + 1, 1);
            }
            if (visitor != null && !blank) {
                visitor.value(dataKeys, lineOffsets[i] + blockIndent, lineOffsets[i] + l.length(), true, false);
            }
            b.append(blank ? (blockIndent >= 0 && l.length() > blockIndent ? l.substring(blockIndent) : "")
                    : l.substring(blockIndent)).append('\n');
            lastConsumed = i + 1;
        }
        // 소비한 원본 줄에 해당하는 의미 줄을 건너뛴다(블록 안의 '#'도 내용으로 취급)
        while (idx < lines.size() && lines.get(idx).no <= lastConsumed) {
            idx++;
        }
        String s = b.toString();
        if (chomp == 'k') {
            return s;
        }
        while (s.endsWith("\n")) {
            s = s.substring(0, s.length() - 1);
        }
        return chomp == 'c' && !s.isEmpty() ? s + "\n" : s;
    }

    /** 이미 검증한 스칼라/flow 목록에서 구문·주석을 빼고 실제 값의 범위를 전달한다. */
    private void recordValue(String text, int line, int col, Object parsed) {
        if (parsed instanceof List) {
            String flow = stripCommentAfterBracket(text, line, col + 1);
            int i = 1;
            for (Object item : (List<?>) parsed) {
                while (i < flow.length() - 1 && flow.charAt(i) <= ' ') { i++; }
                int e = i;
                if (flow.charAt(i) == '"' || flow.charAt(i) == '\'') {
                    e = closingQuote(flow, i, line, col + 1) + 1;
                }
                while (e < flow.length() - 1 && flow.charAt(e) != ',') { e++; }
                recordScalar(flow.substring(i, e), line, col + i, item);
                i = e + 1;
            }
        } else { recordScalar(text, line, col, parsed); }
    }

    private void recordScalar(String text, int line, int col, Object parsed) {
        if (!(parsed instanceof String) && !(parsed instanceof Number)) { return; }
        int a = 0;
        while (a < text.length() && text.charAt(a) <= ' ') { a++; }
        if (a == text.length()) { return; }
        boolean quoted = text.charAt(a) == '"' || text.charAt(a) == '\'';
        int e;
        if (quoted) {
            e = closingQuote(text, a, line, col + 1);
            a++;
        } else {
            e = text.indexOf(" #", a);
            if (e < 0) { e = text.length(); }
            while (e > a && text.charAt(e - 1) <= ' ') { e--; }
        }
        if (e > a) {
            int base = lineOffsets[line - 1] + col;
            visitor.value(dataKeys, base + a, base + e, parsed instanceof String, !quoted && parsed instanceof String);
        }
    }

    /** "key:" 형태로 시작하는지(따옴표 키 포함). */
    private static boolean looksLikeKey(String t) {
        try {
            keyEnd(new Line(0, 0, t));
            return true;
        } catch (YamlError e) {
            return false;
        }
    }

    /** 키 끝(':' 위치)을 찾는다. 콜론 뒤는 공백·줄끝이어야 한다. */
    private static int keyEnd(Line l) {
        String t = l.text;
        char c0 = t.charAt(0);
        if (c0 == '?') {
            throw new YamlError("COMPLEX_KEY_UNSUPPORTED", l.no, l.indent + 1);
        }
        int i = 0;
        if (c0 == '"' || c0 == '\'') {
            i = closingQuote(t, 0, l.no, l.indent + 1) + 1;
        }
        for (; i < t.length(); i++) {
            if (t.charAt(i) == ':' && (i + 1 == t.length() || t.charAt(i + 1) == ' ')) {
                return i;
            }
            if (t.charAt(i) == ' ' && i + 1 < t.length() && t.charAt(i + 1) == '#') {
                break;
            }
        }
        throw new YamlError("EXPECTED_KEY", l.no, l.indent + 1);
    }

    private static String key(String k, Line l) {
        k = k.trim();
        checkIndicators(k, l.no, l.indent + 1);
        if (k.startsWith("\"") || k.startsWith("'")) {
            return quoted(k, l.no, l.indent + 1);
        }
        if (k.isEmpty()) {
            throw new YamlError("EMPTY_KEY", l.no, l.indent + 1);
        }
        return k;
    }

    /** 스칼라 또는 스칼라 flow 목록을 해석한다. */
    private Object scalarOrFlow(String rest, int no, int col) {
        String v = rest.trim();
        if (v.startsWith("[")) {
            return flowList(v, no, col);
        }
        if (stripComment(v).equals("{}")) return new LinkedHashMap<String,Object>();
        if (v.startsWith("{")) {
            throw new YamlError("FLOW_MAPPING_UNSUPPORTED", no, col);
        }
        if (v.startsWith(">")) {
            throw new YamlError("FOLDED_UNSUPPORTED", no, col);
        }
        if (v.startsWith("|")) {
            throw new YamlError("BLOCK_SCALAR_POSITION", no, col);
        }
        return scalar(v,no,col,exactNumbers);
    }

    static Object scalar(String v, int no, int col) {
        return scalar(v,no,col,false);
    }

    private static Object scalar(String v,int no,int col,boolean exactNumbers) {
        checkIndicators(v, no, col);
        if (v.startsWith("\"") || v.startsWith("'")) {
            int end = closingQuote(v, 0, no, col);
            String after = v.substring(end + 1).trim();
            if (!after.isEmpty() && !after.startsWith("#")) {
                throw new YamlError("TEXT_AFTER_QUOTE", no, col + end + 1);
            }
            return quoted(v.substring(0, end + 1), no, col);
        }
        String p = stripComment(v);
        if (p.equals("true")) {
            return Boolean.TRUE;
        }
        if (p.equals("false")) {
            return Boolean.FALSE;
        }
        if (p.equals("null") || p.equals("~")) {
            return null;
        }
        if(exactNumbers&&p.matches("-?(?:0|[1-9][0-9]*)(?:\\.[0-9]+)?(?:[eE][+-]?[0-9]+)?")){
            // 구문상 숫자인 초과 입력은 문자열로 바꾸지 않는다. 개별 제약에 미해결을 전파한다.
            if(p.length()>100)return null;
            try{return new java.math.BigDecimal(p);}
            catch(NumberFormatException invalid){return null;}
        }
        if (p.matches("-?(0|[1-9][0-9]{0,17})")) {
            return Long.valueOf(p);
        }
        if (p.matches("-?(0|[1-9][0-9]{0,17})\\.[0-9]{1,17}")) {
            return Double.valueOf(p);
        }
        return p; // 그 밖의 plain 값은 문자열
    }

    /** 앵커·별칭·태그 등 미지원 지시자로 시작하는 값을 거부한다. */
    private static void checkIndicators(String v, int no, int col) {
        if (v.isEmpty()) {
            return;
        }
        char c = v.charAt(0);
        if (c == '&') {
            throw new YamlError("ANCHOR_UNSUPPORTED", no, col);
        }
        if (c == '*') {
            throw new YamlError("ALIAS_UNSUPPORTED", no, col);
        }
        if (c == '!') {
            throw new YamlError("TAG_UNSUPPORTED", no, col);
        }
        if (c == '@' || c == '`') {
            throw new YamlError("RESERVED_INDICATOR", no, col);
        }
    }

    /** plain 스칼라 뒤 " #" 주석을 제거한다. */
    private static String stripComment(String v) {
        int i = v.indexOf(" #");
        return (i >= 0 ? v.substring(0, i) : v).trim();
    }

    private static int closingQuote(String t, int start, int no, int col) {
        char q = t.charAt(start);
        for (int i = start + 1; i < t.length(); i++) {
            char c = t.charAt(i);
            if (q == '"' && c == '\\') {
                i++;
                continue;
            }
            if (c == q) {
                if (q == '\'' && i + 1 < t.length() && t.charAt(i + 1) == '\'') {
                    i++; // '' = 작은따옴표 이스케이프
                    continue;
                }
                return i;
            }
        }
        throw new YamlError("UNTERMINATED_QUOTE", no, col); // 여러 줄 따옴표 스칼라는 미지원
    }

    /** 따옴표 스칼라 해석: 큰따옴표 이스케이프 \" \\ \/ \n \t \r \0 \x{4자리 u}. 그 밖의 이스케이프는 오류. */
    private static String quoted(String q, int no, int col) {
        char kind = q.charAt(0);
        String body = q.substring(1, q.length() - 1);
        if (kind == '\'') {
            return body.replace("''", "'");
        }
        StringBuilder b = new StringBuilder();
        for (int i = 0; i < body.length(); i++) {
            char c = body.charAt(i);
            if (c != '\\') {
                b.append(c);
                continue;
            }
            if (++i >= body.length()) {
                throw new YamlError("BAD_ESCAPE", no, col + i);
            }
            char e = body.charAt(i);
            switch (e) {
                case '"': b.append('"'); break;
                case '\\': b.append('\\'); break;
                case '/': b.append('/'); break;
                case 'n': b.append('\n'); break;
                case 't': b.append('\t'); break;
                case 'r': b.append('\r'); break;
                case '0': b.append('\0'); break;
                case 'u':
                    if (i + 4 >= body.length()) {
                        throw new YamlError("BAD_ESCAPE", no, col + i); // 16진수 4자리 부족
                    }
                    try {
                        b.append((char) Integer.parseInt(body.substring(i + 1, i + 5), 16));
                    } catch (RuntimeException ex) {
                        throw new YamlError("BAD_ESCAPE", no, col + i);
                    }
                    i += 4;
                    break;
                default:
                    // 정규식의 \d 같은 표기는 큰따옴표에서 오류(작은따옴표 사용 안내, RX-06)
                    throw new YamlError("BAD_ESCAPE", no, col + i);
            }
        }
        return b.toString();
    }

    /** 스칼라만 담는 한 줄 flow 목록 [a, "b, c", 'd']. 중첩 목록·mapping은 거부. */
    private List<Object> flowList(String v, int no, int col) {
        String t = stripCommentAfterBracket(v, no, col);
        String inner = t.substring(1, t.length() - 1).trim();
        List<Object> out = new ArrayList<Object>();
        if (inner.isEmpty()) {
            return out;
        }
        int i = 0;
        while (i <= inner.length()) {
            int j = i;
            while (j < inner.length() && inner.charAt(j) == ' ') {
                j++;
            }
            if (j < inner.length() && (inner.charAt(j) == '"' || inner.charAt(j) == '\'')) {
                j = closingQuote(inner, j, no, col) + 1;
            }
            while (j < inner.length() && inner.charAt(j) != ',') {
                if (inner.charAt(j) == '[' || inner.charAt(j) == '{') {
                    throw new YamlError("NESTED_FLOW_UNSUPPORTED", no, col + j);
                }
                j++;
            }
            String item = inner.substring(i, j).trim();
            if (item.isEmpty()) {
                throw new YamlError("EMPTY_FLOW_ITEM", no, col + i);
            }
            out.add(scalar(item,no,col+i,exactNumbers));
            i = j + 1;
        }
        return out;
    }

    private static String stripCommentAfterBracket(String v, int no, int col) {
        int close = v.lastIndexOf(']');
        if (close < 0) {
            throw new YamlError("UNTERMINATED_FLOW", no, col);
        }
        String after = v.substring(close + 1).trim();
        if (!after.isEmpty() && !after.startsWith("#")) {
            throw new YamlError("TEXT_AFTER_FLOW", no, col + close + 1);
        }
        return v.substring(0, close + 1);
    }

    // ---------------- 정규형 작성기(CLI 저장용: 주석은 보존하지 않음, D-18) ----------------

    /** 값을 정규 YAML로 쓴다. 문자열은 해석이 바뀔 수 있으면 따옴표로 감싼다. */
    public static String write(Object v) {
        StringBuilder b = new StringBuilder();
        write(b, v, 0, false);
        return b.toString();
    }

    @SuppressWarnings("unchecked")
    private static void write(StringBuilder b, Object v, int ind, boolean inSeq) {
        if (v instanceof Map) {
            boolean first = true;
            for (Map.Entry<String, Object> e : ((Map<String, Object>) v).entrySet()) {
                if (!(first && inSeq)) {
                    pad(b, ind);
                }
                first = false;
                b.append(str(e.getKey())).append(':');
                writeValue(b, e.getValue(), ind);
            }
        } else if (v instanceof List) {
            for (Object o : (List<Object>) v) {
                pad(b, ind);
                b.append("- ");
                if (o instanceof Map && !((Map<?, ?>) o).isEmpty()) {
                    write(b, o, ind + 2, true);
                } else if (o instanceof List) {
                    b.append('\n');
                    write(b, o, ind + 2, false);
                } else {
                    b.append(scalarText(o)).append('\n');
                }
            }
        }
    }

    private static void writeValue(StringBuilder b, Object val, int ind) {
        if (val instanceof Map && !((Map<?, ?>) val).isEmpty()) {
            b.append('\n');
            write(b, val, ind + 2, false);
        } else if (val instanceof List && !((List<?>) val).isEmpty()) {
            b.append('\n');
            write(b, val, ind + 2, false);
        } else if (val instanceof List) {
            b.append(" []\n");
        } else if (val instanceof Map) {
            b.append(" null\n"); // 빈 mapping은 flow 표기를 쓰지 않고 null로(스키마가 빈 값으로 해석)
        } else {
            b.append(' ').append(scalarText(val)).append('\n');
        }
    }

    /** 업무 YAML plain 문자열의 보호 결과가 다른 타입 또는 구문으로 해석되지 않도록 필요한 경우 인용한다. */
    public static String dataString(String value) {
        if (!value.isEmpty() && "[>{|".indexOf(value.charAt(0)) < 0
                && value.indexOf(',') < 0 && value.indexOf('[') < 0 && value.indexOf(']') < 0
                && value.indexOf('{') < 0 && value.indexOf('}') < 0
                && value.indexOf('\r') < 0 && value.indexOf('\n') < 0) {
            try {
                if (value.equals(scalar(value, 0, 0))) { return value; }
            } catch (YamlError e) { /* 인용이 필요한 문자열 */ }
        }
        return str(value);
    }

    static String scalarText(Object o) {
        if (o == null) {
            return "null";
        }
        if (o instanceof Boolean || o instanceof Long || o instanceof Double) {
            return o.toString();
        }
        if (o instanceof Integer) {
            return o.toString();
        }
        return str(o.toString());
    }

    /**
     * 문자열 표기: plain으로 다시 읽어도 같은 문자열이면 그대로, 역슬래시만 있고 작은따옴표가 없으면 작은따옴표(정규식 가독성),
     * 그 밖에는 큰따옴표 + 이스케이프.
     */
    static String str(String s) {
        boolean plainSafe = !s.isEmpty() && s.matches("[A-Za-z0-9_.\\-/가-힣]+(?: [A-Za-z0-9_.\\-/가-힣]+)*")
                && scalar(s, 0, 0) instanceof String && !s.equals("null") && !s.equals("~");
        if (plainSafe) {
            return s;
        }
        boolean singleOk = !s.isEmpty() && s.indexOf('\'') < 0 && s.indexOf('\n') < 0 && s.indexOf('\r') < 0
                && s.indexOf('\t') < 0;
        for (int i = 0; i < s.length() && singleOk; i++) {
            singleOk = s.charAt(i) >= 0x20;
        }
        if (singleOk) {
            return "'" + s + "'";
        }
        StringBuilder b = new StringBuilder("\"");
        for (char c : s.toCharArray()) {
            switch (c) {
                case '"': b.append("\\\""); break;
                case '\\': b.append("\\\\"); break;
                case '\n': b.append("\\n"); break;
                case '\t': b.append("\\t"); break;
                case '\r': b.append("\\r"); break;
                default:
                    if (c < 0x20) {
                        b.append(String.format(java.util.Locale.ROOT, "\\u%04x", (int) c));
                    } else {
                        b.append(c);
                    }
            }
        }
        return b.append('"').toString();
    }

    private static void pad(StringBuilder b, int n) {
        for (int i = 0; i < n; i++) {
            b.append(' ');
        }
    }
}
