package io.javaapplicationanalyzer.request;

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** 정적으로 확인한 API 경로에서 테스트용 URL과 명령을 생성하는 순수 함수 모음이다. 실제 호출은 하지 않는다. */
public final class RequestSample {
    private static final Pattern VARIABLE = Pattern.compile("\\{([A-Za-z_][A-Za-z0-9_]*)\\}");
    private static final Set<String> METHODS = new HashSet<>(Arrays.asList("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "TRACE"));

    /** 외부 상태를 사용하지 않는 도구 클래스이다. */
    private RequestSample() { }

    /** 요청 바인딩과 주소 생성에 동일한 경로 변수 문법을 사용한다. */
    public static Set<String> pathVariables(String path){
        Set<String> names=new LinkedHashSet<>();
        Matcher matcher=VARIABLE.matcher(path);
        while(matcher.find())names.add(matcher.group(1));
        return Collections.unmodifiableSet(names);
    }

    /**
     * 확인된 경로 변수와 합성 쿼리 값으로 URL을 작성한다.
     * 서버 주소가 없거나 경로 변수가 미해결이면 템플릿으로만 반환한다.
     * @param baseUrl 사용자가 직접 지정한 테스트 서버 주소(미지정 가능)
     * @param path 정적으로 확인한 API 경로
     * @param pathValues 합성 경로 값, 실제 운영 데이터 금지
     * @param queryValues 합성 쿼리 값(동일 키 반복 허용)
     * @return 주소와 미해결 변수 목록
     */
    public static Url buildUrl(String baseUrl, String path, Map<String,String> pathValues, Map<String,List<String>> queryValues) {
        Objects.requireNonNull(path); Objects.requireNonNull(pathValues); Objects.requireNonNull(queryValues);
        if (!path.startsWith("/") || path.startsWith("//") || path.indexOf('?') >= 0 || path.indexOf('#') >= 0 || path.indexOf('\\') >= 0 || hasControl(path)) {
            throw new IllegalArgumentException("지원하지 않는 경로 형식");
        }
        if (path.length() > 8192) throw new IllegalArgumentException("경로 길이 제한");
        rejectDotSegments(path);
        Set<String> unresolved = new LinkedHashSet<>();
        String base = baseUrl == null || baseUrl.isEmpty() ? "{{baseUrl}}" : checkedBase(baseUrl);
        if (base.equals("{{baseUrl}}")) unresolved.add("baseUrl");
        Matcher matcher = VARIABLE.matcher(path);
        StringBuilder result = new StringBuilder(base);
        int offset = 0;
        Set<String> usedPathValues=new HashSet<>();
        while (matcher.find()) {
            // 경로의 고정 구간과 변수의 값을 구분해 인코딩한다.
            result.append(encodePathLiteral(path.substring(offset, matcher.start())));
            String key = matcher.group(1);
            usedPathValues.add(key);
            if (!pathValues.containsKey(key) || pathValues.get(key) == null || pathValues.get(key).isEmpty()) {
                unresolved.add(key);
                result.append("{{").append(key).append("}}");
            } else {
                String value = pathValues.get(key);
                if (value.equals(".") || value.equals("..")) throw new IllegalArgumentException("상대 경로 변수 금지");
                result.append(encode(value, false));
            }
            offset = matcher.end();
        }
        result.append(encodePathLiteral(path.substring(offset)));
        if(!usedPathValues.containsAll(pathValues.keySet()))throw new IllegalArgumentException("선언 경로와 변수 불일치");
        if (queryValues.size() > 1000) throw new IllegalArgumentException("쿼리 수 제한");
        boolean first = true;
        for (Map.Entry<String,List<String>> entry : new TreeMap<>(queryValues).entrySet()) {
            for (String value : entry.getValue()) {
                if (result.length() > 65536) throw new IllegalArgumentException("URL 길이 제한");
                result.append(first ? '?' : '&').append(encode(entry.getKey(), false)).append('=').append(encode(value, false));
                first = false;
            }
        }
        if (result.length() > 65536) throw new IllegalArgumentException("URL 길이 제한");
        return new Url(result.toString(), unresolved);
    }

    /** 실제 테스트 주소의 형식을 검증하며 사용자정보·쿼리·fragment를 포함한 주소를 차단한다. */
    private static String checkedBase(String value) {
        if (value.length() > 8192 || hasControl(value)) throw new IllegalArgumentException("테스트 주소 형식");
        URI uri = URI.create(value);
        if (!("http".equalsIgnoreCase(uri.getScheme()) || "https".equalsIgnoreCase(uri.getScheme())) || uri.getHost() == null || uri.getUserInfo() != null || uri.getRawQuery() != null || uri.getRawFragment() != null) {
            throw new IllegalArgumentException("HTTP(S) 테스트 주소만 지원");
        }
        rejectDotSegments(uri.getPath());
        return uri.toASCIIString().replaceFirst("/+$", "");
    }

    /** 클라이언트의 경로 정규화로 다른 API를 호출할 수 있는 점 세그먼트를 거부한다. */
    private static void rejectDotSegments(String path){for(String part:path.split("/",-1))if(part.equals(".")||part.equals(".."))throw new IllegalArgumentException("상대 경로 세그먼트 금지");}

    /** 지원하지 않는 복잡한 Spring 경로 패턴은 임의로 해석하지 않는다. */
    private static String encodePathLiteral(String value) {
        if (value.indexOf('{') >= 0 || value.indexOf('}') >= 0 || value.indexOf('*') >= 0 || value.indexOf('%') >= 0) throw new IllegalArgumentException("동적 또는 이미 인코딩된 경로 미지원");
        return encode(value, true);
    }

    /** RFC 3986 비예약 문자만 그대로 두며 UTF-8 바이트를 퍼센트 인코딩한다. */
    private static String encode(String value, boolean keepSlash) {
        Objects.requireNonNull(value);
        if (value.length() > 8192 || hasControl(value)) throw new IllegalArgumentException("요청 값 제한");
        StringBuilder b = new StringBuilder();
        char[] hex = "0123456789ABCDEF".toCharArray();
        for (byte raw : value.getBytes(StandardCharsets.UTF_8)) {
            int c = raw & 255;
            if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '.' || c == '_' || c == '~' || (keepSlash && c == '/')) b.append((char)c);
            else b.append('%').append(hex[c >>> 4]).append(hex[c & 15]);
        }
        return b.toString();
    }

    /** 콘솔 및 HTTP 헤더를 교란할 수 있는 제어 문자를 검사한다. */
    private static boolean hasControl(String value) {
        for (int i = 0; i < value.length(); i++) if (Character.isISOControl(value.charAt(i))) return true;
        return false;
    }

    /**
     * 확인된 URL로 POSIX 셸에서 복사할 수 있는 cURL 명령을 작성한다.
     * 미해결 변수나 실제 인증정보를 실행 가능한 샘플로 위장하지 않는다.
     * @param method 확인된 HTTP Method
     * @param url 완성된 테스트 주소
     * @param jsonBody 합성 JSON 본문(없으면 null)
     * @return 실행하지 않은 명령 문자열
     */
    public static String curl(String method, Url url, String jsonBody) {
        if("HEAD".equals(method)&&jsonBody!=null)throw new IllegalArgumentException("HEAD 본문 미지원");
        if (!METHODS.contains(method) || !url.unresolved.isEmpty()) throw new IllegalArgumentException("요청 준비 미완료");
        String cmd = "curl -q --globoff --proto '=http,https' " + verb(method) + " --url " + quote(url.value);
        if (jsonBody != null) {
            if (jsonBody.length() > 65536 || jsonBody.indexOf('\0') >= 0) throw new IllegalArgumentException("본문 제한");
            cmd += " --header 'Content-Type: application/json' --data-binary " + quote(jsonBody);
        }
        return cmd;
    }

    /**
     * 필요한 Header 및 주소 변수를 포함한 POSIX cURL 템플릿을 생성한다.
     * 치환 전에는 실행하지 않아야 하며, 실제 인증 값은 생성하지 않는다.
     */
    public static String curlTemplate(String method, Url url, String jsonBody, Map<String,String> headers) {
        if("HEAD".equals(method)&&jsonBody!=null)throw new IllegalArgumentException("HEAD 본문 미지원");
        validateTemplate(method, url, headers);
        String command = "curl -q --globoff --proto '=http,https' " + verb(method) + " --url " + quote(url.value);
        for (Map.Entry<String,String> header : headers.entrySet()) command += " --header " + quote(header.getKey() + ": {{" + header.getValue() + "}}");
        if (jsonBody != null) {
            if (jsonBody.length() > 65536 || jsonBody.indexOf('\0') >= 0) throw new IllegalArgumentException("본문 제한");
            command += " --header 'Content-Type: application/json' --data-binary " + quote(jsonBody);
        }
        // 주석만으로 미설정 변수를 전송하지 않도록, 실행 전 교체해야 함을 명시한다.
        return "# 템플릿: {{...}} 값을 설정하고 셸 인용을 확인한 뒤 주석을 해제하세요.\n# " + command;
    }

    /** Windows PowerShell용 템플릿. JSON은 생성된 파일로 읽어 인용 차이를 줄인다. */
    public static String curlPowerShellTemplate(String method, Url url, String bodyFile, Map<String,String> headers) {
        if("HEAD".equals(method)&&bodyFile!=null)throw new IllegalArgumentException("HEAD 본문 미지원");
        validateTemplate(method, url, headers);
        if (!url.value.matches("[!-~]+") || url.value.indexOf('"') >= 0 || url.value.indexOf('\\') >= 0) throw new IllegalArgumentException("PowerShell 주소 인용 미지원");
        String command = "curl.exe -q --globoff --proto '=http,https' " + verb(method) + " --url " + quotePowerShell(url.value);
        for (Map.Entry<String,String> header : headers.entrySet()) command += " --header " + quotePowerShell(header.getKey() + ": {{" + header.getValue() + "}}");
        if (bodyFile != null) {
            if (!bodyFile.matches("[A-Za-z0-9][A-Za-z0-9_-]{0,100}\\.json")) throw new IllegalArgumentException("합성 요청 파일명 오류");
            command += " --header 'Content-Type: application/json' --data-binary " + quotePowerShell("@" + bodyFile);
        }
        return "# 템플릿: {{...}} 값을 설정하고 셸 인용을 확인한 뒤 주석을 해제하세요.\n# " + command;
    }

    /** 고정된 메서드 및 정규화된 Header 이름·변수명만 명령의 인자로 허용한다. */
    static void validateTemplate(String method, Url url, Map<String,String> headers) {
        if (!METHODS.contains(method) || url == null || headers == null || headers.size() > 100) throw new IllegalArgumentException("요청 템플릿 입력 오류");
        Set<String> names = new HashSet<>();
        for (Map.Entry<String,String> h : headers.entrySet()) {
            if (!h.getKey().matches("[A-Za-z0-9][A-Za-z0-9_-]{0,79}") || !h.getValue().matches("header_[a-z0-9_]{1,80}") || !names.add(h.getKey().toLowerCase(Locale.ROOT)) || h.getKey().equalsIgnoreCase("Content-Type") || (h.getKey().equalsIgnoreCase("Cookie")&&!h.getValue().equals("header_cookie"))) throw new IllegalArgumentException("Header 템플릿 입력 오류");
        }
    }

    /**
     * Windows PowerShell에서 사용할 curl.exe 명령을 작성한다.
     * PowerShell 버전별 네이티브 인용 차이로 JSON이 변형되지 않도록 본문은 별도 UTF-8 파일을 참조한다.
     * @param method 확인된 HTTP Method
     * @param url 완성된 테스트 주소
     * @param bodyFile 생성된 합성 JSON 파일명(현재 디렉터리, 본문이 없으면 null)
     * @return 실행하지 않은 PowerShell 명령 문자열
     */
    public static String curlPowerShell(String method, Url url, String bodyFile) {
        if("HEAD".equals(method)&&bodyFile!=null)throw new IllegalArgumentException("HEAD 본문 미지원");
        if (!METHODS.contains(method) || !url.unresolved.isEmpty()) {
            throw new IllegalArgumentException("요청 준비 미완료");
        }
        // 네이티브 명령 인자에서 인용 문자, 공백, 제어 문자가 재해석되지 않는 범위만 허용한다.
        if (!url.value.matches("[!-~]+") || url.value.indexOf('"') >= 0 || url.value.indexOf('\\') >= 0) {
            throw new IllegalArgumentException("PowerShell 주소 인용 미지원");
        }
        String command = "curl.exe -q --globoff --proto '=http,https' " + verb(method)
                + " --url " + quotePowerShell(url.value);
        if (bodyFile != null) {
            // 파일 경로를 임의 소스 문자열로 구성하지 않는다. 생성된 안전한 파일명만 허용한다.
            if (!bodyFile.matches("[A-Za-z0-9][A-Za-z0-9_-]{0,100}\\.json")) {
                throw new IllegalArgumentException("합성 요청 파일명 오류");
            }
            command += " --header 'Content-Type: application/json' --data-binary "
                    + quotePowerShell("@" + bodyFile);
        }
        return command;
    }

    /** Form 및 Multipart를 동일한 URL·Header 검증 경로로 출력한다. JSON 기존 명령은 그대로 유지한다. */
    public static String curlPayload(String method,Url url,RequestPayload payload,Map<String,String> headers,String id,boolean powershell){
        return curlPayload(method,url,payload,headers,Collections.emptyMap(),id,powershell);
    }
    public static String curlPayload(String method,Url url,RequestPayload payload,Map<String,String> headers,Map<String,String> fixedHeaders,String id,boolean powershell){
        if("HEAD".equals(method)&&payload!=null)throw new IllegalArgumentException("HEAD 본문 미지원");
        boolean template=!url.unresolved.isEmpty()||!headers.isEmpty();
        validateFixedHeaders(headers,fixedHeaders);
        if(payload==null||RequestPayload.JSON.equals(payload.mediaType)){
            String body=payload==null?null:payload.json, file=payload==null?null:payload.fileName(id,0);
            String command=powershell?(template?curlPowerShellTemplate(method,url,file,headers):curlPowerShell(method,url,file)):(template?curlTemplate(method,url,body,headers):curl(method,url,body));
            return appendFixedHeaders(command,fixedHeaders,powershell?RequestSample::quotePowerShell:RequestSample::quote);
        }
        validateTemplate(method,url,headers);
        if(powershell&&(!url.value.matches("[!-~]+")||url.value.indexOf('"')>=0||url.value.indexOf('\\')>=0))throw new IllegalArgumentException("PowerShell 주소 인용 미지원");
        java.util.function.Function<String,String> q=powershell?RequestSample::quotePowerShell:RequestSample::quote;
        String command=(powershell?"curl.exe":"curl")+" -q --globoff --proto '=http,https' " + verb(method)+" --url "+q.apply(url.value);
        for(Map.Entry<String,String> header:headers.entrySet())command+=" --header "+q.apply(header.getKey()+": {{"+header.getValue()+"}}");
        command=appendFixedHeaders(command,fixedHeaders,q);
        if(RequestPayload.FORM.equals(payload.mediaType))command+=" --header 'Content-Type: application/x-www-form-urlencoded' --data-binary "+q.apply(powershell?"@"+payload.fileName(id,0):payload.encodedForm());
        else for(int i=0;i<payload.parts.size();i++){RequestPayload.Part p=payload.parts.get(i);if(p.file)command+=" --form "+q.apply(p.name+"=@"+payload.fileName(id,i)+";type=text/plain");else {if(powershell&&(p.value.indexOf('"')>=0||p.value.indexOf('\\')>=0))throw new IllegalArgumentException("PowerShell multipart 인용 미해결");command+=" --form-string "+q.apply(p.name+"="+p.value);}}
        return template?"# 템플릿: {{...}} 값을 설정하고 셸 인용을 확인한 뒤 주석을 해제하세요.\n# "+command:command;
    }

    private static String appendFixedHeaders(String command,Map<String,String> headers,java.util.function.Function<String,String> quote){
        StringBuilder output=new StringBuilder(command);
        for(Map.Entry<String,String> header:headers.entrySet())output.append(" --header ").append(quote.apply(header.getKey()+": "+header.getValue()));
        return output.toString();
    }

    /** 고정 매핑값은 안전한 토큰만 허용하며 인증 및 기본 매체 헤더는 제외한다. */
    static void validateFixedHeaders(Map<String,String> variables,Map<String,String> headers){
        Set<String> used=new TreeSet<>(String.CASE_INSENSITIVE_ORDER);
        used.addAll(variables.keySet());
        if(used.size()+headers.size()>100)throw new IllegalArgumentException("Header 매핑 제한");
        for(Map.Entry<String,String> entry:headers.entrySet()){
            String key=entry.getKey();
            if(!key.matches("[A-Za-z0-9][A-Za-z0-9_-]{0,79}")||!entry.getValue().matches("[A-Za-z0-9_.-]{1,64}")||!used.add(key)
                    ||key.equalsIgnoreCase("Authorization")||key.equalsIgnoreCase("Cookie")||key.equalsIgnoreCase("Accept")||key.equalsIgnoreCase("Content-Type"))
                throw new IllegalArgumentException("Header 매핑값 입력 오류");
        }
    }

    /** PowerShell 문자열의 작은따옴표는 두 번 기록해 변수/명령 치환을 차단한다. */
    private static String quotePowerShell(String value) {
        return "'" + value.replace("'", "''") + "'";
    }

    /** POSIX 단일 인용 문자열로 셸 구문 해석을 방지한다. */
    private static String quote(String value) { return "'" + value.replace("'", "'\\''") + "'"; }

    /** HEAD는 응답 Content-Length만큼 본문을 기다리지 않도록 전용 모드를 사용한다. */
    private static String verb(String method){
        return "HEAD".equals(method)?"--head":"--request "+method;
    }

    /** URL 값과 생성 준비 상태를 분리하여 보존한다. 실제 호출 성공을 뜻하지 않는다. */
    public static final class Url {
        public final String value;
        public final Set<String> unresolved;
        /** 생성 시점의 미해결 목록을 불변 값으로 유지한다. */
        private Url(String value, Collection<String> unresolved) {
            this.value = value;
            this.unresolved = Collections.unmodifiableSet(new LinkedHashSet<>(unresolved));
        }
    }
}
