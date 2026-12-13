package io.javaapplicationanalyzer.analysis;


import io.javaapplicationanalyzer.config.Settings;
import io.javaapplicationanalyzer.model.*;
import java.io.*;
import java.util.*;
import io.javaapplicationanalyzer.analysis.JavaSourceAnalyzer.Row;
import java.util.regex.*;
import javax.xml.XMLConstants;
import javax.xml.parsers.*;
import org.w3c.dom.*;
import org.xml.sax.InputSource;
import org.xml.sax.helpers.DefaultHandler;

/** 빌드 실행 없이 모듈 경계와 명시적인 의존성 선언을 수집한다. */
public final class ProjectStructure {
    private final Settings settings;
    private final Map<String,String> modules=new TreeMap<>();
    private final List<SemanticEntry> rows=new ArrayList<>();
    // 실제 빌드 파일에서 확인한 직접 모듈 의존성만 타입 가시성 후보로 사용한다.
    private final Map<String,String> coordinates=new TreeMap<>();
    private final Map<String,Set<String>> dependencyCoordinates=new TreeMap<>();
    private final Map<String,Set<String>> directModules=new TreeMap<>();
    private ModuleVisibility visibility=new ModuleVisibility(Collections.emptySet(),Collections.emptyMap());
    private final Map<String,Set<String>> gradleProjects=new TreeMap<>();
    private final Map<String,Set<String>> gradleReferences=new TreeMap<>();
    private final Set<String> ambiguousGradleRoots=new HashSet<>(),ambiguousGradleBuilds=new HashSet<>();
    private static final String PROJECT_PATH=":(?:[A-Za-z0-9_-]{1,120}:){0,31}[A-Za-z0-9_-]{1,120}";
    private static final Pattern PROJECT_DEP=Pattern.compile("^\\s*(implementation|api|compileOnly)\\s*(?:\\(\\s*)?project\\s*\\(\\s*(['\"])("+PROJECT_PATH+")\\2\\s*\\)\\s*\\)?\\s*;?\\s*$");
    private static final Pattern INCLUDED_PATH=Pattern.compile("(['\"])("+PROJECT_PATH+")\\1");
    private static final String COORD="[A-Za-z0-9_.-]{1,120}";
    private static final Pattern GRADLE_DEP=Pattern.compile("^\\s*(implementation|api|compileOnly|runtimeOnly|testImplementation|testRuntimeOnly)\\s*(?:\\(\\s*)?(['\"])("+COORD+"):("+COORD+"):("+COORD+")\\2\\s*\\)?\\s*;?\\s*$");
    /** 분석 실행의 동일한 설정과 읽기 제한을 적용한다. */
    public ProjectStructure(Settings settings){this.settings=Objects.requireNonNull(settings);}
    /** 실제 발견된 빌드 파일을 기준으로 모듈을 식별한다. 부모 POM 다운로드나 빌드 평가를 하지 않는다. */
    List<SemanticEntry> analyzeSemantic(Inventory inventory,List<Diagnostic> diagnostics){
        modules.clear();rows.clear();coordinates.clear();dependencyCoordinates.clear();directModules.clear();gradleProjects.clear();gradleReferences.clear();ambiguousGradleRoots.clear();ambiguousGradleBuilds.clear();modules.put("",StableId.of("MODULE","."));
        Set<String> gradleBuildDirs=new HashSet<>();
        for(SourceFile file:inventory.files){if(file.scope==SourceFile.Scope.TEST)continue;String name=file.path().getFileName().toString();if(name.startsWith("build.gradle")&&Arrays.asList("build.gradle","build.gradle.kts").contains(name)&&!gradleBuildDirs.add(parent(file.relativePath)))ambiguousGradleBuilds.add(parent(file.relativePath));if(Arrays.asList("pom.xml","build.gradle","build.gradle.kts").contains(name)){String dir=parent(file.relativePath);modules.put(dir,StableId.of("MODULE",dir.isEmpty()?".":dir));}}
        for(Map.Entry<String,String> entry:modules.entrySet()){SemanticEntry row=new SemanticEntry(entry.getValue(),"PROJECT","분석 진단");row.put("MODULE",label(entry.getKey()));row.put("CONTEXT","모듈 디렉터리 후보 / 빌드 및 런타임 구성 미확인");row.confidence(Confidence.PARTIAL);rows.add(row);}
        long bytes=0;
        for(SourceFile file:inventory.files){if(file.scope==SourceFile.Scope.TEST)continue;String name=file.path().getFileName().toString();if(!Arrays.asList("pom.xml","build.gradle","build.gradle.kts","settings.gradle","settings.gradle.kts").contains(name))continue;
            if((bytes+=file.bytes)>16L*1024*1024){note(file,diagnostics,"빌드 파일 전체 읽기 상한 초과");continue;}
            try{String text=read(file);if(name.equals("pom.xml"))maven(file,text);else gradle(file,text);}catch(java.util.concurrent.CancellationException cancelled){throw cancelled;}catch(IOException|RuntimeException|ParserConfigurationException|org.xml.sax.SAXException ex){note(file,diagnostics,"빌드 선언 파싱 제한 또는 안전 XML 차단");}}
        Map<String,List<String>> index=new HashMap<>();
        for(Map.Entry<String,String> entry:coordinates.entrySet())index.computeIfAbsent(entry.getValue(),k->new ArrayList<>()).add(entry.getKey());
        for(Map.Entry<String,Set<String>> entry:dependencyCoordinates.entrySet())for(String dependency:entry.getValue()){
            List<String> matches=index.getOrDefault(dependency,Collections.emptyList());
            if(matches.size()==1)directModules.computeIfAbsent(entry.getKey(),k->new TreeSet<>()).add(matches.get(0));
        }
        connectGradle();
        visibility=new ModuleVisibility(modules.keySet(),directModules);
        return new ArrayList<>(rows);
    }
    /** 가장 가까운 실제 빌드 파일 디렉터리로 귀속한다. 동일 이름의 모듈도 경로가 다르면 별개이다. */
    public String module(String relativeFile){return label(modulePath(relativeFile));}
    /** 빌드 분석 모델과 보고서 행을 전달하지 않고 선언 해석에 필요한 관계만 전달한다. */
    ModuleVisibility visibility(){return visibility;}
    /** 정규화된 모듈 경로는 타입, SQL, 보고서의 공통 범위 식별자로 사용한다. */
    public String modulePath(String relativeFile){return ModuleVisibility.modulePath(modules.keySet(),relativeFile);}
    /** 명시 직접 의존성은 정적 가시성 후보이다. 빌드의 유효 클래스패스를 보장하지 않는다. */
    public boolean visible(String from,String to){return visibility.visible(from,to);}
    /** 호출 모듈을 포함한 정적 후보 집합. 전이/프로필/동적 빌드는 추정하지 않는다. */
    public Set<String> visibleModules(String from){return visibility.visibleModules(from);}
    private String label(String dir){return modules.get(dir)+" / "+(dir.isEmpty()?".":dir);}
    private static String parent(String path){int split=path.lastIndexOf('/');return split<0?"":path.substring(0,split);}
    /** 직접 선언된 POM 좌표와 dependency만 읽는다. 관리/프로필/변수의 유효값은 미확인이다. */
    private void maven(SourceFile f,String text)throws ParserConfigurationException,IOException,org.xml.sax.SAXException{
        DocumentBuilderFactory factory=DocumentBuilderFactory.newInstance();factory.setNamespaceAware(true);factory.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING,true);factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl",true);factory.setFeature("http://xml.org/sax/features/external-general-entities",false);factory.setFeature("http://xml.org/sax/features/external-parameter-entities",false);factory.setAttribute(XMLConstants.ACCESS_EXTERNAL_DTD,"");factory.setAttribute(XMLConstants.ACCESS_EXTERNAL_SCHEMA,"");factory.setAttribute("http://www.oracle.com/xml/jaxp/properties/maxElementDepth","128");factory.setXIncludeAware(false);factory.setExpandEntityReferences(false);
        DocumentBuilder builder=factory.newDocumentBuilder();builder.setErrorHandler(new DefaultHandler());builder.setEntityResolver((a,b)->{throw new org.xml.sax.SAXException("blocked");});Element root=builder.parse(new InputSource(new StringReader(text))).getDocumentElement();if(!name(root).equals("project"))throw new IOException("pom");
        SemanticEntry row=buildRow(f,"Maven 정적 선언");String artifact=coordinate(root,"artifactId");String group=coordinate(root,"groupId"),version=coordinate(root,"version");row.add("CONTEXT","프로젝트 좌표: "+group+":"+artifact+":"+version);
        String dir=parent(f.relativePath);if(validCoordinate(group)&&validCoordinate(artifact)&&validCoordinate(version)&&absentOr(root,"packaging","jar"))coordinates.put(dir,group+":"+artifact+":"+version);
        Element modules=child(root,"modules");if(modules!=null)for(Element module:children(modules,"module")){String path=module.getTextContent().trim();String candidate=(dir.isEmpty()?"":dir+"/")+path;if(path.matches("[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*")&&!path.contains("..")&&this.modules.containsKey(candidate))row.add("CONTEXT","Maven 모듈 선언: "+label(candidate));else row.add("DIAGNOSTICS","Maven 모듈 경로 미해결/분석 범위 외; 원문 미출력");}
        Element dependencies=child(root,"dependencies");if(dependencies!=null)for(Element dep:children(dependencies,"dependency")){
            String dg=coordinate(dep,"groupId"),da=coordinate(dep,"artifactId"),dv=coordinate(dep,"version"),scope=coordinate(dep,"scope");
            row.add("CONTEXT","dependency 선언: "+dg+":"+da+":"+dv+" / scope "+scope);
            // classifier, systemPath 또는 비표준 packaging은 동일 이름 모듈로 치환하지 않는다.
            if(validCoordinate(dg)&&validCoordinate(da)&&validCoordinate(dv)&&(absentOr(dep,"scope","compile","provided"))&&children(dep,"classifier").isEmpty()&&children(dep,"systemPath").isEmpty()&&absentOr(dep,"type","jar"))dependencyCoordinates.computeIfAbsent(dir,k->new TreeSet<>()).add(dg+":"+da+":"+dv);
        }
        if(child(root,"parent")!=null||child(root,"profiles")!=null||child(root,"dependencyManagement")!=null)row.add("DIAGNOSTICS","부모/BOM/관리 버전/프로필의 실제 유효 의존성 미확인");rows.add(row);
    }
    /** Gradle 파일의 명시 선언만 수집한다. 임의 스크립트 실행과 projectDir 재매핑은 지원하지 않는다. */
    private void gradle(SourceFile file,String text){
        SemanticEntry row=buildRow(file,"Gradle 정적 선언 후보");
        String dir=parent(file.relativePath),name=file.path().getFileName().toString();
        boolean multiline=text.contains("/*")||text.contains("*/")||text.contains("\"\"\"")||text.contains("'''");
        if(name.startsWith("settings.gradle")){
            // 기본 프로젝트 디렉터리 매핑을 확정할 수 있는 최소 settings 구문만 지원한다.
            Set<String> included=new TreeSet<>();boolean safe=!multiline;
            for(String raw:text.split("\\R")){
                String line=raw.trim();if(line.isEmpty()||line.startsWith("//"))continue;if(line.length()>8192){safe=false;break;}
                if(line.matches("rootProject\\.name\\s*=\\s*(['\"])[A-Za-z0-9_.-]+\\1\\s*;?"))continue;
                if(!line.startsWith("include")||line.length()>8192){safe=false;break;}
                String list=line.substring(7).trim();if(list.endsWith(";"))list=list.substring(0,list.length()-1).trim();
                if(list.startsWith("(")){if(!list.endsWith(")")){safe=false;break;}list=list.substring(1,list.length()-1).trim();}
                Matcher paths=INCLUDED_PATH.matcher(list);int last=0;
                while(paths.find()){
                    if(!list.substring(last,paths.start()).matches(last==0?"\\s*":"\\s*,\\s*")){safe=false;break;}
                    String target=(dir.isEmpty()?"":dir+"/")+paths.group(2).substring(1).replace(':','/');
                    if(!included.add(target)){safe=false;break;}last=paths.end();
                }
                if(last==0||!list.substring(last).trim().isEmpty())safe=false;
                if(!safe)break;
            }
            if(!safe||gradleProjects.containsKey(dir)||ambiguousGradleRoots.contains(dir)){
                ambiguousGradleRoots.add(dir);gradleProjects.remove(dir);
                row.add("DIAGNOSTICS","Gradle settings 동적/복수 선언으로 모듈 연결 미해결");
            }else{gradleProjects.put(dir,included);for(String target:included)if(modules.containsKey(target))row.add("CONTEXT","Gradle include 후보: "+label(target));}
            rows.add(row);return;
        }
        if(multiline){row.add("DIAGNOSTICS","복합 주석/문자열 Gradle 미해결; 의존성 추정 생략");rows.add(row);return;}
        // 중괄호가 독립 행인 단순 최상위 dependencies 블록만 project 연결에 사용한다.
        // 조건부/복합 문장을 유효 의존성으로 오인하지 않는다.
        int depth=0;boolean dependencyBlock=false,safe=true;Set<String> references=new TreeSet<>();
        for(String raw:text.split("\\R")){
            String line=raw.trim();if(line.isEmpty()||line.startsWith("//"))continue;if(line.length()>8192){safe=false;break;}
            Matcher m=GRADLE_DEP.matcher(line);if(m.matches())row.add("CONTEXT","Gradle 리터럴 좌표 후보: "+m.group(3)+":"+m.group(4)+":"+m.group(5)+" / "+m.group(1));
            if(line.matches("[A-Za-z][A-Za-z0-9_]*\\s*\\{")){if(depth==0)dependencyBlock=line.matches("dependencies\\s*\\{");depth++;continue;}
            if(line.equals("}")){if(--depth<0){safe=false;break;}if(depth==0)dependencyBlock=false;continue;}
            if(line.contains("{")||line.contains("}")){safe=false;break;}
            Matcher ref=PROJECT_DEP.matcher(line);
            if(depth==1&&dependencyBlock&&ref.matches()&&line.chars().filter(c->c=='(').count()==line.chars().filter(c->c==')').count())references.add(ref.group(3));
            // project 의존성을 재구성할 수 있는 다른 구문이 섞이면 연결을 중단한다.
            else if(line.contains("project(")||line.contains("project (")||line.contains("projectDir")){safe=false;break;}
        }
        if(safe&&depth==0&&!references.isEmpty()&&!ambiguousGradleBuilds.contains(dir))gradleReferences.computeIfAbsent(dir,k->new TreeSet<>()).addAll(references);
        row.add("DIAGNOSTICS","Gradle 조건/변수/version catalog/플러그인 및 실제 의존성 선택 미확인");rows.add(row);
    }
    /** 가장 가까운 명시 settings 범위에서 확인한 직접 project 의존성만 타입 가시성 후보로 연결한다. */
    private void connectGradle(){
        for(Map.Entry<String,Set<String>> entry:gradleReferences.entrySet()){
            String source=entry.getKey(),scope=source;
            while(!gradleProjects.containsKey(scope)&&!ambiguousGradleRoots.contains(scope)&&!scope.isEmpty())scope=parent(scope);
            Set<String> included=gradleProjects.get(scope);if(included==null||!source.equals(scope)&&!included.contains(source))continue;
            for(String path:entry.getValue()){
                String dest=(scope.isEmpty()?"":scope+"/")+path.substring(1).replace(':','/');
                if(!dest.equals(source)&&included.contains(dest)&&modules.containsKey(dest)&&!ambiguousGradleBuilds.contains(dest))directModules.computeIfAbsent(source,k->new TreeSet<>()).add(dest);
            }
        }
    }
    /** 빌드 원문·저장소 URL은 출력하지 않는다. */
    private SemanticEntry buildRow(SourceFile file,String kind){SemanticEntry row=new SemanticEntry(StableId.of("BUILD",file.relativePath),"PROJECT","분석 진단");row.put("MODULE",module(file.relativePath));row.evidence(file.relativePath,file.relativePath);row.put("CONTEXT",kind);row.confidence(Confidence.PARTIAL);return row;}
    private static String name(Element e){return e.getLocalName()==null?e.getTagName():e.getLocalName();}
    private static List<Element> children(Element parent,String name){List<Element> out=new ArrayList<>();for(Node n=parent.getFirstChild();n!=null;n=n.getNextSibling())if(n instanceof Element&&name((Element)n).equals(name))out.add((Element)n);return out;}
    private static Element child(Element parent,String name){List<Element> xs=children(parent,name);return xs.size()==1?xs.get(0):null;}
    /** 중복 XML 요소를 값 생략으로 처리하지 않는다. */
    private static boolean absentOr(Element parent,String key,String... allowed){List<Element> list=children(parent,key);return list.isEmpty()||list.size()==1&&Arrays.asList(allowed).contains(list.get(0).getTextContent().trim());}
    private static boolean validCoordinate(String value){return !value.equals("미확인")&&value.matches(COORD);}
    private static String coordinate(Element parent,String key){Element value=child(parent,key);String text=value==null?"":value.getTextContent().trim();return text.matches(COORD)?text:"미확인";}
    private String read(SourceFile file)throws IOException{try(InputStream in=file.open();ByteArrayOutputStream out=new ByteArrayOutputStream()){byte[] buffer=new byte[8192];int n;while((n=in.read(buffer))!=-1){if(out.size()+n>settings.maxFileBytes)throw new IOException("limit");out.write(buffer,0,n);}String text=settings.decode(out.toByteArray(),file.relativePath);return text.startsWith("\uFEFF")?text.substring(1):text;}}
    private static void note(SourceFile f,List<Diagnostic> diagnostics,String reason){diagnostics.add(new Diagnostic("BUILD_DECL_PARTIAL",f.relativePath,Confidence.PARTIAL,reason,"빌드 실행 없이 정적 선언을 확인하세요."));}

    public List<Row> analyze(Inventory inventory,List<Diagnostic> diagnostics){return new SemanticGraph(analyzeSemantic(inventory,diagnostics)).project();}
}
