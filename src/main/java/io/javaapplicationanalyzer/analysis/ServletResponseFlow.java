package io.javaapplicationanalyzer.analysis;

import io.javaapplicationanalyzer.analysis.JavaDeclarationIndex.Type;
import io.javaapplicationanalyzer.analysis.syntax.Syntax.MethodTree;
import io.javaapplicationanalyzer.analysis.syntax.Syntax.Tree;
import io.javaapplicationanalyzer.model.ApiBoundary;
import java.util.*;

/** 한 실행 경로에서 Servlet 응답의 현재 본문과 커밋 상태를 보존한다. */
final class ServletResponseFlow {
    enum Commit { BUFFERED, POSSIBLE, COMMITTED, REPLACED }
    enum Writer { OPEN, CLOSED, UNKNOWN }
    enum Delivery { ALLOWED, FORBIDDEN, UNKNOWN }

    /** HEAD와 상태의 본문 제한은 쓰기 시점이 아니라 최종 종료에서 적용한다. */
    static Delivery delivery(String verb,Integer code){
        if("HEAD".equals(verb))return Delivery.FORBIDDEN;
        if(code==null||code<100||code>599)return Delivery.UNKNOWN;
        if(code<200||code==204||code==205||code==304
                ||"CONNECT".equals(verb)&&code<300)return Delivery.FORBIDDEN;
        return Delivery.ALLOWED;
    }

    static final ServletResponseFlow EMPTY=new ServletResponseFlow(Commit.BUFFERED,200,Writer.OPEN,0,0,0L,
            ApiBoundary.Body.NONE,Collections.emptyList(),Collections.emptyList(),false,false);

    static final class Field {
        final Type owner;
        final MethodTree method;
        final Tree site;
        final String path,type;
        final List<PrivacyClassifier.Match> matches;

        Field(Type owner,MethodTree method,Tree site,String path,String type,List<PrivacyClassifier.Match> matches){
            this.owner=owner;
            this.method=method;
            this.site=site;
            this.path=path;
            this.type=type;
            this.matches=matches;
        }
    }

    final Commit commit;
    final Integer status;
    final Writer writer;
    final int generation;
    final int buffer;
    final long bytes;
    final ApiBoundary.Body body;
    final List<Field> fields;
    final List<DataOrigin> origins;
    final boolean incomplete,creditUnknown;

    private ServletResponseFlow(Commit commit,Integer status,Writer writer,int generation,int buffer,long bytes,ApiBoundary.Body body,List<Field> fields,
                                List<DataOrigin> origins,boolean incomplete,boolean creditUnknown){
        this.commit=commit;
        this.status=status;
        this.writer=writer;
        this.generation=generation;
        this.buffer=buffer;
        this.bytes=bytes;
        this.body=body;
        this.fields=fields;
        this.origins=origins;
        this.incomplete=incomplete;
        this.creditUnknown=creditUnknown;
    }

    ServletResponseFlow bufferSize(int size){
        if(body!=ApiBoundary.Body.NONE||commit!=Commit.BUFFERED)return this;
        return new ServletResponseFlow(commit,status,writer,generation,size,0,body,fields,origins,incomplete,creditUnknown);
    }

    ServletResponseFlow status(Integer code){
        if(committed())return this;
        Integer next=commit==Commit.POSSIBLE&&!Objects.equals(code,status)?null:code;
        return new ServletResponseFlow(commit,next,writer,generation,buffer,bytes,body,fields,origins,incomplete,creditUnknown);
    }

    ServletResponseFlow flushed(boolean close){
        if(commit==Commit.REPLACED)return this;
        return new ServletResponseFlow(Commit.COMMITTED,status,close?Writer.CLOSED:writer,generation,
                buffer,bytes,body,fields,origins,incomplete,creditUnknown);
    }

    /** reset 이후 이전 Writer의 사용 결과는 보장되지 않는다. resetBuffer는 기존 Writer와 상태를 보존한다. */
    ServletResponseFlow replaced(boolean reset,boolean terminal){
        boolean uncertain=commit==Commit.POSSIBLE;
        Integer next=reset?Integer.valueOf(200):status;
        return new ServletResponseFlow(terminal?Commit.REPLACED:Commit.BUFFERED,
                terminal||uncertain&&!Objects.equals(status,next)?null:next,reset?Writer.OPEN:writer,
                reset?generation+1:generation,buffer,0,
                terminal||uncertain?ApiBoundary.Body.UNKNOWN:ApiBoundary.Body.NONE,
                Collections.emptyList(),Collections.emptyList(),terminal||uncertain,terminal||uncertain);
    }

    boolean committed(){return commit==Commit.COMMITTED||commit==Commit.REPLACED;}

    ServletResponseFlow unresolved(){
        if(commit==Commit.REPLACED||writer==Writer.CLOSED)return this;
        boolean written=committed();
        return new ServletResponseFlow(written?Commit.COMMITTED:Commit.POSSIBLE,written?status:null,Writer.UNKNOWN,generation,buffer,bytes,
                written?body:ApiBoundary.Body.UNKNOWN,written?fields:Collections.emptyList(),
                written?origins:Collections.emptyList(),true,true);
    }

    ServletResponseFlow append(ApiBoundary.Body form,List<Field> appended,DataOrigin origin,int characters,
                               boolean fieldsIncomplete,boolean valueUnknown){
        if(commit==Commit.REPLACED||writer==Writer.CLOSED)return this;
        if(writer==Writer.UNKNOWN)return unresolved();
        long total=characters<0||bytes<0?-1:bytes+8L*characters;
        Commit next=commit==Commit.BUFFERED&&(total<0||total>0&&(buffer==0||total>buffer))?Commit.POSSIBLE:commit;
        boolean ambiguous=body!=ApiBoundary.Body.NONE&&(body!=form||form!=ApiBoundary.Body.SCALAR);
        if(fields.size()+appended.size()>256||origins.size()>=256)return unresolved();
        List<Field> finalFields=new ArrayList<>(fields);
        finalFields.addAll(appended);
        List<DataOrigin> finalOrigins=new ArrayList<>(origins);
        if(origin!=null)finalOrigins.add(origin);
        return new ServletResponseFlow(next,status,writer,generation,buffer,total,body==ApiBoundary.Body.NONE?form:body,
                Collections.unmodifiableList(finalFields),Collections.unmodifiableList(finalOrigins),
                incomplete||ambiguous||fieldsIncomplete,creditUnknown||valueUnknown);
    }
}
