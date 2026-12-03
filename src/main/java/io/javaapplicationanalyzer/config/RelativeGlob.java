package io.javaapplicationanalyzer.config;

import java.util.*;
import java.util.regex.Pattern;

/** 플랫폼 독립적인 루트 상대 경로 glob. 별표는 DP로 처리하여 지수적 역추적을 피한다. */
public final class RelativeGlob {
    private final List<List<Token>> alternatives=new ArrayList<>();
    private static final class Token {
        final int kind; final char literal; final Pattern group;
        Token(int kind,char literal,Pattern group){this.kind=kind;this.literal=literal;this.group=group;}
    }
    /** 슬래시를 구분자로 사용하며 대소문자를 구분한다. 이중 별표 디렉터리 패턴은 루트 직속 경로도 포함한다. */
    public RelativeGlob(String glob){
        if(glob.isEmpty()||glob.length()>256||glob.startsWith("/")||glob.contains("\\")||glob.contains(".."))throw new IllegalArgumentException("상대 경로 glob 오류");
        for(String alternative:expand(glob))alternatives.add(tokens(alternative));
    }
    private static List<String> expand(String glob){
        List<String> result=new ArrayList<>();result.add(glob);
        for(int i=0;i<result.size();){String s=result.get(i);int open=s.indexOf('{');if(open<0){if(s.indexOf('}')>=0)throw new IllegalArgumentException("glob 중괄호 오류");i++;continue;}
            int close=s.indexOf('}',open+1);if(close<0||s.substring(open+1,close).contains("{"))throw new IllegalArgumentException("glob 중괄호 오류");
            String[] choices=s.substring(open+1,close).split(",",-1);if(result.size()-1+choices.length>64)throw new IllegalArgumentException("glob 선택 상한 초과");
            result.remove(i);for(String choice:choices)result.add(s.substring(0,open)+choice+s.substring(close+1));
        }return result;
    }
    private static List<Token> tokens(String glob){
        List<Token> out=new ArrayList<>();for(int i=0;i<glob.length();i++){char c=glob.charAt(i);
            if(c=='*'){
                if(i+1<glob.length()&&glob.charAt(i+1)=='*'){boolean dir=(i==0||glob.charAt(i-1)=='/')&&i+2<glob.length()&&glob.charAt(i+2)=='/';out.add(new Token(dir?3:2,'\0',null));i+=dir?2:1;}
                else out.add(new Token(1,'\0',null));
            }else if(c=='?')out.add(new Token(4,'\0',null));
            else if(c=='['){int end=glob.indexOf(']',i+1);if(end<0)throw new IllegalArgumentException("glob 문자 집합 오류");String chars=glob.substring(i+1,end);if(chars.isEmpty()||chars.indexOf('/')>=0||chars.indexOf('[')>=0||chars.contains("&&"))throw new IllegalArgumentException("glob 문자 집합 오류");if(chars.startsWith("!"))chars="^"+chars.substring(1);else if(chars.startsWith("^"))chars="\\"+chars;out.add(new Token(5,'\0',Pattern.compile("["+chars+"]")));i=end;
            }else out.add(new Token(0,c,null));
        }return out;
    }
    /** 경로의 접두사 도달 가능성만 유지한다. 재귀 호출과 정규식 전체 경로 매칭을 사용하지 않는다. */
    public boolean matches(String path){
        for(List<Token> alternative:alternatives){int n=path.length();boolean[] prev=new boolean[n+1];prev[0]=true;
            for(Token token:alternative){boolean[] next=new boolean[n+1];if(token.kind>=1&&token.kind<=3)next[0]=prev[0];boolean seen=prev[0];
                for(int j=1;j<=n;j++){char c=path.charAt(j-1);switch(token.kind){
                    case 0:next[j]=prev[j-1]&&c==token.literal;break;
                    case 1:next[j]=prev[j]||c!='/'&&next[j-1];break;
                    case 2:next[j]=prev[j]||next[j-1];break;
                    case 3:next[j]=prev[j]||seen&&c=='/';seen|=prev[j];break;
                    case 4:next[j]=prev[j-1]&&c!='/';break;
                    case 5:next[j]=prev[j-1]&&c!='/'&&token.group.matcher(String.valueOf(c)).matches();break;
                    default:throw new AssertionError();
                }}prev=next;
            }if(prev[n])return true;
        }return false;
    }
}
