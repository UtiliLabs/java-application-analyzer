package io.javaapplicationanalyzer.analysis;

import io.javaapplicationanalyzer.model.SpecSecurity;
import io.javaapplicationanalyzer.model.StableId;
import java.util.*;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** 요청의 인증 의미와 분석 실행에 한정된 보호값 대조를 관리한다. */
final class RequestCredentials {
    private static final Pattern STANDARD=Pattern.compile("(?i)(?:^|[^a-z0-9])(?:auth(?:entication|orization)?|signature|jwt|csrf|xsrf|session(?:id)?|token|secret|password|credential|api[-_]?key|cookie|pin|otp|인증[ _-]?코드)(?:$|[^a-z0-9])");
    private static final Pattern DESCRIBED_VALUE=Pattern.compile("(?i)(?:\\b(?:PIN|OTP|JWT|CSRF|XSRF|signature|session(?:[ -]?id)?|auth(?:entication)?[ -]?code)\\b|인증[ ]?코드|일회용[ ]?비밀번호|세션[ ]?식별값|주민등록번호|여권번호|계좌번호|휴대전화번호)\\s*(?:[:=]\\s*[A-Za-z0-9_+/.-]{3,}|\\s+[0-9][0-9-]{2,})(?![A-Za-z0-9])");
    private static final Pattern METADATA_KEY=Pattern.compile("(?<![\\p{L}\\p{N}_.$-])([\\p{L}\\p{N}_.$-]{1,100})\\s*[:=]\\s*");
    private static final Pattern METADATA_VALUE=Pattern.compile("\"([^\"\\r\\n]+)\"|'([^'\\r\\n]+)'|([A-Za-z0-9_+./~%=-]+)");
    private static final String MASK="[REDACTED]";

    static boolean describedValue(String text){return DESCRIBED_VALUE.matcher(text).find();}
    private final Map<String,Set<String>> positions=new HashMap<>();
    private final ValueIndex values;

    RequestCredentials(){this(new ValueIndex());}
    RequestCredentials(ValueIndex values){this.values=values;}

    void add(SpecSecurity security){
        if(security==null)return;
        for(Object definition:security.schemes.values())if(definition instanceof Map){
            Map<?,?> scheme=(Map<?,?>)definition;
            if("http".equals(scheme.get("type")))add("header","Authorization");
            else if("apiKey".equals(scheme.get("type")))add(String.valueOf(scheme.get("in")),String.valueOf(scheme.get("name")));
        }
    }

    void add(String location,String name){positions.computeIfAbsent(location,k->new HashSet<>()).add(key(location,name));}
    void add(RequestCredentials other){
        other.positions.forEach((location,names)->positions.computeIfAbsent(location,k->new HashSet<>()).addAll(names));
        values.add(other.values);
    }

    /** 소스 매핑 또는 기본값의 원문은 현재 선언을 처리하는 동안에만 사용한다. */
    void remember(Object value){
        if(value instanceof String||value instanceof Number||value instanceof Boolean)
            values.remember(value.toString());
    }

    void observeMetadata(String text){
        if(text==null||text.length()>4096)return;
        Matcher key=METADATA_KEY.matcher(text);
        Matcher value=METADATA_VALUE.matcher(text);
        while(key.find()){
            String name=key.group(1);
            if(!protects("",name)&&positions.keySet().stream().noneMatch(location->protects(location,name)))continue;
            if(value.region(key.end(),text.length()).lookingAt()){
                for(int i=1;i<=3;i++)if(value.group(i)!=null){
                    String token=value.group(i);
                    remember(token);
                    if(i==3&&token.endsWith("."))remember(token.substring(0,token.length()-1));
                    break;
                }
            }
        }
    }

    String description(String text){
        observeMetadata(text);
        String safe=JavaAnalysisSession.safeDescription(text);
        return safe.equals(mask(safe))?safe:"";
    }

    String mask(String text){return values.mask(text);}
    void shareProtectedValues(RequestCredentials other){values.add(other.values);}
    boolean containsProtected(Object value){
        if(value instanceof Map){
            for(Object item:((Map<?,?>)value).values())if(containsProtected(item))return true;
        }else if(value instanceof Iterable){
            for(Object item:(Iterable<?>)value)if(containsProtected(item))return true;
        }else if(value instanceof String||value instanceof Number||value instanceof Boolean){
            String text=value.toString();
            return !text.equals(mask(text));
        }
        return false;
    }

    /** 같은 실행의 메타데이터 복제본을 보호한다. 길이와 해시만 보존하며 원문을 결과에 보관하지 않는다. */
    static final class ValueIndex {
        private final Map<Integer,Set<String>> digests=new TreeMap<>(Collections.reverseOrder());
        private final Set<Integer> candidates=new HashSet<>();
        private void remember(String text){
            if(text.isEmpty()||text.length()>200||text.equals(MASK))return;
            candidates.add(text.hashCode());
            digests.computeIfAbsent(text.length(),n->new HashSet<>()).add(StableId.of("CREDENTIAL",text));
        }
        private void add(ValueIndex other){
            if(this==other)return;
            candidates.addAll(other.candidates);
            other.digests.forEach((length,hashes)->digests.computeIfAbsent(length,n->new HashSet<>()).addAll(hashes));
        }
        private String mask(String text){
            if(digests.isEmpty()||text.isEmpty())return text;
            StringBuilder safe=null;
            int copied=0;
            for(int start=0;start<text.length();start++){
                if(text.startsWith(MASK,start)){start+=MASK.length()-1;continue;}
                for(Map.Entry<Integer,Set<String>> group:digests.entrySet()){
                    int end=start+group.getKey();
                    if(end>text.length())continue;
                    // 짧은 값은 식별자의 일부와 혼동하지 않고 실제 토큰일 때 대조한다.
                    if(group.getKey()<4&&((start>0&&Character.isLetterOrDigit(text.charAt(start-1)))
                            ||(end<text.length()&&Character.isLetterOrDigit(text.charAt(end)))))continue;
                    String candidate=text.substring(start,end);
                    if(!candidates.contains(candidate.hashCode())||!group.getValue().contains(StableId.of("CREDENTIAL",candidate)))continue;
                    if(safe==null)safe=new StringBuilder(text.length());
                    safe.append(text,copied,start).append(MASK);
                    copied=end;
                    start=end-1;
                    break;
                }
            }
            return safe==null?text:safe.append(text,copied,text.length()).toString();
        }
    }

    boolean protects(String location,String name){
        if(name.isEmpty())return false;
        if(positions.getOrDefault(location,Collections.emptySet()).contains(key(location,name)))return true;
        // Spring RequestParam은 쿼리와 폼에 공통으로 바인딩될 수 있다.
        if((location.equals("form")||location.equals("multipart"))&&positions.getOrDefault("query",Collections.emptySet()).contains(name))return true;
        String tokens=name.replaceAll("([A-Z]+)([A-Z][a-z])","$1_$2").replaceAll("([a-z0-9])([A-Z])","$1_$2");
        return STANDARD.matcher(tokens).find();
    }

    private static String key(String location,String name){return location.equals("header")?name.toLowerCase(Locale.ROOT):name;}
}
