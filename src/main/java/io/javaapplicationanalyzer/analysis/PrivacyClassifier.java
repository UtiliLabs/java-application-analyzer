package io.javaapplicationanalyzer.analysis;

import java.text.Normalizer;
import io.javaapplicationanalyzer.config.Settings;
import java.util.*;
import java.util.regex.Pattern;

/**
 * 요청·응답 선언의 실제 필드명과 타입, 명시적 설명을 이용한 오프라인 분류 규칙.
 * 법적 해당성이나 실제 값은 판단하지 않으며, 불확실한 이름은 양성으로 확정하지 않는다.
 */
public final class PrivacyClassifier {
    public enum CreditMeaning { PRESENT, EXCLUDED, UNRESOLVED }
    private static final Map<String,Rule> RULES=new LinkedHashMap<>();
    private static final Map<String,String> LABELS=new LinkedHashMap<>();
    private static final Pattern CREDIT_DESCRIPTION=Pattern.compile("(?iu)(?:개인|회원|고객|차주)(?:의)?\\s*신용\\s*(?:점수|등급|평점)(?=$|[\\s,.)]|[은는이를을]\\s)|\\b(?:personal|individual|consumer|customer|borrower)[ -]+credit[ -]+(?:score|rating|grade)s?\\b");
    private static final Pattern FINANCE_DESCRIPTION=Pattern.compile("(?iu)신용\\s*(?:점수|등급|평점)|상환\\s*(?:예정액|금액|잔액)|\\b(?:credit[ -]+(?:score|rating|grade)|(?:scheduled|expected|upcoming)[ -]+repayment[ -]+(?:amount|balance))s?\\b");
    private static final Pattern NON_PERSONAL_DESCRIPTION=Pattern.compile("(?iu)비개인|신용정보(?:를|는)?\\s*(?:제외|미포함)|(?:아닌|아닙니다|않)|\\b(?:not|no|without|excludes?|corporate|business)\\b");
    private static final Pattern CREDIT_INFORMATION=Pattern.compile("(?iu)신용\\s*정보|\\bcredit[ -]+(?:information|data)\\b");
    private static final class Rule {
        final String id,kind; final boolean number,context;
        Rule(String id,String kind,boolean number,boolean context){this.id=id;this.kind=kind;this.number=number;this.context=context;}
    }
    /** 정규화된 전체 이름만 비교한다. 부분 문자열 매칭에 의한 오탐을 방지한다. */
    private static void rule(String id,String kind,boolean number,boolean context,String...names){
        Rule r=new Rule(id,kind,number,context);for(String name:names)if(RULES.put(normalize(name),r)!=null)throw new IllegalStateException("Duplicate privacy rule");
    }
    static {
        rule("PI-CONTACT","PI",true,false,"phone","phoneNo","phoneNumber","mobile","mobileNo","mobileNumber","mobilePhone","cellPhone","cellPhoneNumber","customerPhone","memberPhone","전화번호","휴대전화번호","휴대폰번호");
        rule("PI-CONTACT","PI",false,false,"email","emailAddress","customerEmail","memberEmail","이메일","전자우편주소");
        rule("PI-PERSON","PI",false,false,"customerName","memberName","userName","fullName","realName","customerNm","memberNm","custNm","mbrNm","birthDate","dateOfBirth","birthday","고객명","회원명","성명","생년월일");
        rule("PI-ID","PI",true,false,"memberId","customerId","userId","memberNo","customerNo","custNo","mbrNo","회원번호","고객번호","사용자ID");
        rule("PI-ADDRESS","PI",false,true,"homeAddress","residentialAddress","postalAddress","address","주소","거주지주소");
        rule("CREDIT-SCORE","CREDIT",true,false,"creditScore","creditRating","creditGrade","creditScores","creditRatings","creditGrades","personalCreditScore","personalCreditRating","customerCreditScore","memberCreditScore","신용점수","신용등급","개인신용점수");
        rule("CREDIT-ACCOUNT","CREDIT",true,true,"accountNo","accountNumber","acctNo","bankAccountNo","bankAccountNumber","cardNo","cardNumber","creditCardNumber","계좌번호","카드번호","신용카드번호");
        rule("CREDIT-TRANSACTION","CREDIT",true,true,"loanAmount","loanBalance","accountBalance","cardBalance","creditLimit","repaymentAmount","overdueAmount","transactionAmount","대출금액","대출잔액","계좌잔액","신용한도","연체금액","거래금액");
        rule("CREDIT-INCOME-DEBT","CREDIT",true,true,"annualIncome","monthlyIncome","personalIncome","outstandingDebt","totalDebt","debtBalance","연소득","월소득","잔존채무","총채무","채무잔액");
        // 금융권 축약어는 의미가 명확한 이름만 등록하고 개인 업무 문맥을 추가로 요구한다.
        rule("PI-ABBR","PI",true,true,"custId","mbrId","custPhoneNo","custTelNo","mbrTelNo","custMobileNo","mbrMobileNo");
        rule("PI-ABBR","PI",false,true,"custEmail","mbrEmail","custAddr","mbrAddr");
        rule("CREDIT-ABBR","CREDIT",true,true,"crdtScr","crdtScore","crdtGrade","crdtRating","loanAmt","loanBal","acctBal","overdueAmt","creditLmt","repayAmt");
        rule("SENSITIVE-HEALTH","SENSITIVE",false,false,"medicalHistory","healthRecord","healthRecords","diagnosisCode","medicalDiagnosis","diseaseName","geneticInformation","질병명","진단코드","건강정보","의료정보","병력");
        rule("UNIQUE-ID","UNIQUE",true,false,"rrn","residentRegistrationNumber","residentRegNo","residentNumber","juminNo","passportNo","passportNumber","driverLicenseNo","drivingLicenseNumber","alienRegistrationNumber","alienRegNo","주민등록번호","여권번호","운전면허번호","외국인등록번호");
        rule("AUTH-SECRET","AUTH",false,false,"password","passwd","pwd","authorization","accessToken","refreshToken","apiKey","authToken","otp","pin","비밀번호","인증토큰","접근토큰","인증번호");
        LABELS.put("개인정보","PI");LABELS.put("개인신용정보","CREDIT");LABELS.put("민감정보","SENSITIVE");LABELS.put("고유식별정보","UNIQUE");LABELS.put("인증정보","AUTH");
    }
    /** 개별 분류의 판단과 근거를 보존한다. */
    public static final class Match {
        public final String kind,rule,status;
        private Match(String kind,String rule,String status){this.kind=kind;this.rule=rule;this.status=status;}
    }
    private PrivacyClassifier(){}
    /** NFKC와 전체 이름 비교로 snake_case·camelCase·한글 필드명을 동일하게 처리한다. */
    static String normalize(String name){return Normalizer.normalize(name==null?"":name,Normalizer.Form.NFKC).toLowerCase(Locale.ROOT).replaceAll("[^\\p{L}\\p{N}]","");}
    /** 경로의 마지막 필드만 이름 규칙에 사용하고 상위 경로는 문맥에만 사용한다. */
    private static String leaf(String path){String s=path.substring(path.lastIndexOf('.')+1);return s.replace("[]","");}
    /** 명시적 타입 및 개인 업무 문맥과 함께 분류한다. 불충분하면 U를 유지한다. */
    public static List<Match> classify(String path,String sourceName,String type,String description,String context,Map<String,String> dictionary){
        Map<String,Match> result=new LinkedHashMap<>();String desc=description==null?"":description.trim();
        for(Map.Entry<String,String> label:LABELS.entrySet())if(desc.equals(label.getKey())||desc.startsWith("["+label.getKey()+"]"))add(result,label.getValue(),"DECLARED-LABEL","Y");
        // 주석이 비개인·법인 정보라고 명시하면 자동 이름 규칙의 확정을 억제한다.
        String combined=normalize(path+" "+sourceName+" "+context+" "+desc);
        boolean corporate=combined.matches(".*(corporate|company|merchant|businessaccount|organization|법인|기업|사업자|비개인|공용|테스트용).*" );
        boolean person=combined.matches(".*(member|customer|person|individual|consumer|borrower|user|cust|mbr|개인|회원|고객|차주|사용자).*" );
        String rawType=type.trim().replace("java.lang.","").replace("java.math.","");if(rawType.matches("(?:java\\.util\\.)?(List|Set|Collection)<[A-Za-z0-9.]+>"))rawType=rawType.substring(rawType.indexOf('<')+1,rawType.length()-1);if(rawType.endsWith("[]")&&!rawType.equals("char[]")&&!rawType.equals("byte[]"))rawType=rawType.substring(0,rawType.length()-2);boolean text=rawType.matches("String|CharSequence|char|Character|char\\[\\]");boolean number=rawType.matches("byte|short|int|long|float|double|Byte|Short|Integer|Long|Float|Double|BigDecimal|BigInteger");
        Set<String> names=new LinkedHashSet<>(Arrays.asList(normalize(leaf(path)),normalize(sourceName),normalize(desc)));
        for(Map.Entry<String,String> e:dictionary.entrySet())if(names.contains(normalize(e.getKey())))names.add(normalize(e.getValue()));
        boolean negativeCreditDescription=excludesCredit(desc);
        for(String name:names){
            Rule r=RULES.get(name);
            if(r==null)continue;
            boolean typeOk=text||r.number&&number||r.id.equals("PI-PERSON")&&name.matches("birthdate|dateofbirth|birthday|생년월일")
                    &&rawType.matches("(?:java\\.(?:time|util|sql)\\.)?(LocalDate|LocalDateTime|Date)");
            boolean conflict=r.kind.equals("CREDIT")&&negativeCreditDescription;
            boolean known=typeOk&&!corporate&&(!r.context||person)&&!conflict;
            add(result,r.kind,conflict?"CREDIT-MEANING-CONFLICT":r.id,known?"Y":"U");
        }
        if(FINANCE_DESCRIPTION.matcher(desc).find()){
            boolean explicit=(text||number)&&!corporate&&!NON_PERSONAL_DESCRIPTION.matcher(desc).find()
                    &&(CREDIT_DESCRIPTION.matcher(desc).find()||person&&desc.matches("(?iu)^(?:신용\\s*(?:점수|등급|평점)|credit[ -]+(?:score|rating|grade)s?)\\s*(?:반환|조회|제공|response|return)?[.]?$"));
            add(result,"CREDIT",explicit?"CREDIT-DESCRIPTION":"CREDIT-MEANING-UNKNOWN",explicit?"Y":"U");
        }
        if(names.stream().anyMatch(n->n.matches("id|amount|balance|account|accountid|income|debt|identifier|금액|잔액|거래번호")))
            add(result,"CREDIT","CREDIT-MEANING-UNKNOWN","U");
        // 개인신용·민감·고유식별정보가 Y이면 개인정보 분류에도 동일 근거를 연결한다.
        for(Match m:new ArrayList<>(result.values()))if(Arrays.asList("CREDIT","SENSITIVE","UNIQUE").contains(m.kind))add(result,"PI",m.rule,m.status);
        return new ArrayList<>(result.values());
    }
    static boolean excludesCredit(String description){
        return NON_PERSONAL_DESCRIPTION.matcher(description).find()
                &&(FINANCE_DESCRIPTION.matcher(description).find()||CREDIT_INFORMATION.matcher(description).find());
    }
    /** 설명이 상충하면 자동 후보를 미확정으로 바꾸고 명시 분류 및 사용자 정책을 보존한다. */
    static List<Match> conflictingCredit(List<Match> prior){
        Set<String> automatic=new HashSet<>();
        for(Match match:prior)if(match.kind.equals("CREDIT")&&match.status.equals("Y")
                &&!match.rule.equals("DECLARED-LABEL")&&!match.rule.startsWith("USER-POLICY-"))automatic.add(match.rule);
        if(automatic.isEmpty())return prior;
        List<Match> resolved=new ArrayList<>(prior.size());
        for(Match match:prior)resolved.add(automatic.contains(match.rule)
                ?new Match(match.kind,"CREDIT-MEANING-CONFLICT","U"):match);
        return resolved;
    }
    /** 내장 분류의 근거를 보존하면서 정확히 일치하는 기업 정책만 추가한다. 내장 Y를 하향하지 않는다. */
    public static List<Match> classify(String path,String sourceName,String type,String description,String context,Settings settings){
        List<Match> result=classify(path,sourceName,type,description,context,settings.dictionary);
        for(Settings.PrivacyRule rule:settings.privacyRules)if(rule.matches(path,sourceName,type,context)){
            // 정책상 포함 판단과 실제 값·법적 해당성의 확인은 다른 개념이다.
            result.add(new Match(rule.kind,"USER-POLICY-"+rule.id,"Y"));
            if(Arrays.asList("CREDIT","SENSITIVE","UNIQUE").contains(rule.kind))result.add(new Match("PI","USER-POLICY-"+rule.id,"Y"));
        }
        return result;
    }
    /** 일부 명확한 기술 파라미터는 분석된 선언 범위에서만 비보호정보로 분류한다. */
    public static boolean knownNeutral(String field,String type){String n=normalize(leaf(field)),t=type.replace("java.lang.","");
        return n.matches("page|pageno|pagenumber|pagesize|offset|limit|batchsize")&&t.matches("int|long|short|Integer|Long|Short")||n.matches("includehistory|includeaccount|ascending|descending|enabled")&&t.matches("boolean|Boolean");
    }
    /** 신용정보 규칙에 미일치한 필드와 기술·비신용 항목임을 확인한 필드를 구분한다. */
    public static CreditMeaning creditMeaning(String path,String type,List<Match> matches){
        if(matches.stream().anyMatch(m->m.kind.equals("CREDIT")&&m.status.equals("Y")))return CreditMeaning.PRESENT;
        if(matches.stream().anyMatch(m->m.kind.equals("CREDIT")))return CreditMeaning.UNRESOLVED;
        String key=normalize(leaf(path));
        boolean technical=knownNeutral(path,type)||key.matches("status|statuscode|resultcode|success|kind|channel|xchannel|requestid|xrequestid|traceid|correlationid")
                &&type.replace("java.lang.","").matches("String|int|long|Integer|Long|boolean|Boolean");
        return technical||matches.stream().anyMatch(m->m.status.equals("Y"))?CreditMeaning.EXCLUDED:CreditMeaning.UNRESOLVED;
    }
    private static void add(Map<String,Match> out,String kind,String rule,String status){Match old=out.get(kind);if(old==null||old.status.equals("U")&&status.equals("Y"))out.put(kind,new Match(kind,rule,status));}
}
