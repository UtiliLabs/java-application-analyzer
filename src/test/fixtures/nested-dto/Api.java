package fixture;

import org.springframework.web.bind.annotation.*;
import org.slf4j.Logger;
import org.springframework.cache.Cache;
import org.springframework.web.client.RestClient;
import org.springframework.web.client.RestOperations;
import org.springframework.http.ResponseEntity;
import com.fasterxml.jackson.annotation.JsonProperty;
import com.fasterxml.jackson.annotation.JsonIgnore;
import java.util.Base64;
import org.apache.ibatis.annotations.Param;

/** 실제 서버·외부 시스템을 호출하지 않는 중첩 DTO 정답 소스. */
@RestController
class Api {
    Logger logger;
    Cache cache;
    RestOperations http;
    RestClient rest;
    Worker worker;
    Unknown unknown;
    Mapper mapper;
    @PostMapping("/chain") void chain(@RequestBody MemberData body){logger.info(body.getContact().getPhone());}
    @PostMapping("/field") void field(@RequestBody MemberData body){logger.info(body.contact.phone);}
    @PostMapping("/mixed") void mixed(@RequestBody MemberData body){logger.info(body.getContact().phone);}
    @PostMapping("/alias") void alias(@RequestBody MemberData body){Contact c=body.getContact();logger.info(c.getPhone());}
    @PostMapping("/return") int score(@RequestBody MemberData body){return body.getContact().getScore();}
    @PostMapping("/service") void service(@RequestBody MemberData body){worker.send(body.getContact());}
    @PostMapping("/repeat") void repeat(@RequestBody MemberData body){logger.info(body.getContact().getPhone());cache.put("test",body.getContact().getScore());}
    @PostMapping("/encoded") void encoded(@RequestBody MemberData body){logger.info(Base64.getEncoder().encodeToString(body.getContact().getPhone().getBytes()));}
    @PostMapping("/http") void http(@RequestBody MemberData body){http.postForObject("https://example.invalid",body.getContact().getScore(),String.class);}
    @PostMapping("/fluentHeap") void fluentHeap(@RequestBody MemberData body,@RequestParam String email,@RequestParam String phoneNo){
        if(body==null||body.contact==null)return;
        Contact alias=body.contact;
        if(body.contact==null)logger.info(phoneNo);
        MutableRequest independent=new MutableRequest();
        independent.phone=email;
        rest.post().uri("https://example.invalid").body(alias).retrieve();
        logger.info(body.contact.phone);
        logger.info(independent.phone);
    }
    @PostMapping("/fluentFinally") void fluentFinally(@RequestParam String email){
        try{
            rest.get().uri("https://example.invalid").retrieve();
            return;
        }finally{
            logger.info(email);
        }
    }
    @PostMapping("/nullBinding") void nullBinding(@RequestParam String phoneNo,@RequestParam String email){
        if(phoneNo==null)logger.info(phoneNo);
        else logger.info(email);
    }
    @PostMapping("/unknownFieldValue") void unknownFieldValue(@RequestBody MemberData body,@RequestParam String email){
        if(body==null||body.contact==null)return;
        Contact alias=body.contact;
        alias.phone=unknown.result();
        logger.info(body.contact.phone);
        logger.info("{}",body.contact.getScore());
        logger.info(email);
    }
    @PostMapping("/branch") void branch(@RequestBody MemberData body,@RequestParam boolean flag){if(flag)logger.info(body.getContact().getPhone());}
    @PostMapping("/mutateParent") void mutateParent(@RequestBody MemberData body){Contact c=body.getContact();unknown.change(body);logger.info(c.getPhone());}
    @PostMapping("/mutateChild") void mutateChild(@RequestBody MemberData body){Contact c=body.getContact();unknown.changeContact(c);logger.info(body.getContact().getPhone());}
    @PostMapping("/mutateChain") void mutateChain(@RequestBody MemberData body){body.getContact().change();logger.info(body.getContact().getPhone());}
    @PostMapping("/mutateField") void mutateField(@RequestBody MemberData body){body.contact.change();logger.info(body.getContact().getPhone());}
    @PostMapping("/snapshot") void snapshot(@RequestBody MemberData body){String p=body.getContact().getPhone();unknown.change(body);logger.info(p);}
    @PostMapping("/constructor") void construct(@RequestBody MemberData body){
        Contact c=body.getContact();
        Wrapper w=new Wrapper(body);
        logger.info(c.getPhone());
        logger.info(body.contact.getPhone());
    }
    @PostMapping("/staticGetter") void staticGetter(@RequestBody StaticDto body){logger.info(body.getPhone());}
    @PostMapping("/ignored") void ignored(@RequestBody IgnoredDto body){logger.info(body.getPhone());}
    @PostMapping("/readOnly") void readOnly(@RequestBody ReadOnlyDto body){logger.info(body.getPhone());}
    @PostMapping("/collision") void collision(@RequestBody CollisionDto body){logger.info(body.getPhone());}
    @PostMapping("/custom") void custom(@RequestBody CustomDto body){logger.info(body.getPhone());}
    @PostMapping("/unbound") void unbound(@RequestParam MemberData body){logger.info(body.getContact().getPhone());}
    @PostMapping("/mapper") void mapper(@RequestBody MemberData body){mapper.save(body);}
    @PostMapping("/mapperAlias") void mapperAlias(@RequestBody MemberData body){mapper.saveAlias(body);}
    @PostMapping("/mapperMutated") void mapperMutated(@RequestBody MemberData body){unknown.change(body);mapper.save(body);}
    @PostMapping("/mapperWrongGetter") void mapperWrongGetter(@RequestBody OtherDto body){mapper.saveOther(body);}
    @PostMapping("/localCtor") void localCtor(@RequestParam String phoneNo){LocalBean bean=new LocalBean(phoneNo);logger.info(bean.getPhone());}
    @PostMapping("/localField") void localField(@RequestParam String phoneNo){LocalBean bean=new LocalBean("fixed");bean.phone=phoneNo;logger.info(bean.phone);}
    @PostMapping("/localSetter") void localSetter(@RequestParam String phoneNo){LocalBean bean=new LocalBean("fixed");LocalBean alias=bean;alias.setPhone(phoneNo);logger.info(bean.getPhone());}
    @PostMapping("/localClear") void localClear(@RequestParam String phoneNo){LocalBean bean=new LocalBean(phoneNo);LocalBean alias=bean;alias.setPhone("fixed");logger.info(bean.getPhone());}
    @PostMapping("/localBranch") void localBranch(@RequestParam String phoneNo,@RequestParam boolean flag){LocalBean bean=new LocalBean(phoneNo);if(flag){bean.setPhone("fixed");}logger.info(bean.getPhone());}
    @PostMapping("/localUnknown") void localUnknown(@RequestParam String phoneNo){LocalBean bean=new LocalBean(phoneNo);bean.custom("fixed");logger.info(bean.getPhone());}
    @PostMapping("/localEscape") void localEscape(@RequestParam String phoneNo){LocalBean bean=new LocalBean(phoneNo);Object alias=bean;logger.info(bean.getPhone());}
    @PostMapping("/localCast") void localCast(@RequestParam String phoneNo){LocalBean bean=new LocalBean(phoneNo);Object alias=(Object)bean;logger.info(bean.getPhone());}
    @PostMapping("/localCopy") String localCopy(@RequestParam String phoneNo){LocalBean bean=new LocalBean(phoneNo);String copy=bean.getPhone();bean.setPhone("fixed");return copy;}
    @PostMapping("/localService") void localService(@RequestParam String phoneNo){LocalBean bean=new LocalBean(phoneNo);logger.info(LocalFactory.read(bean));}
    @PostMapping("/localFactory") void localFactory(@RequestParam String phoneNo){LocalBean bean=LocalFactory.create(phoneNo);logger.info(bean.getPhone());}
    @PostMapping("/localIndependent") void localIndependent(@RequestParam String phoneNo){LocalBean a=new LocalBean(phoneNo);LocalBean b=new LocalBean("fixed");b.setPhone("other");logger.info(a.getPhone());}
    @PostMapping("/localReassign") void localReassign(@RequestParam String phoneNo){LocalBean a=new LocalBean(phoneNo);LocalBean b; b=a;b.phone="fixed";logger.info(a.getPhone());}
    @PostMapping("/localOverload") void localOverload(@RequestParam String phoneNo){OverloadedBean a=new OverloadedBean(phoneNo);logger.info(a.getPhone());}
    @PostMapping("/localOtherOverload") void localOtherOverload(@RequestParam String phoneNo){OverloadedBean a=new OverloadedBean(1);logger.info(a.getPhone());}
    @PostMapping("/localCredit") int localCredit(@RequestParam int creditScore){CreditBean a=new CreditBean();a.score=creditScore;return a.score;}
    @PostMapping("/localMapper") void localMapper(@RequestParam String phoneNo){LocalBean a=new LocalBean(phoneNo);mapper.saveLocal(a);}
    @PostMapping("/localResponse") LocalEnvelope localResponse(@RequestParam String phoneNo){return new LocalEnvelope(phoneNo);}
    @PostMapping("/localWrapper") ResponseEntity<LocalEnvelope> localWrapper(@RequestParam String phoneNo){return ResponseEntity.ok(new LocalEnvelope(phoneNo));}
    @PostMapping("/localWrapperChanged") ResponseEntity<LocalEnvelope> localWrapperChanged(@RequestParam String phoneNo){LocalEnvelope x=new LocalEnvelope(phoneNo);ResponseEntity<LocalEnvelope> result=ResponseEntity.ok(x);x.value="fixed";return result;}
    @PostMapping("/localResponseIgnored") LocalHidden localResponseIgnored(@RequestParam String phoneNo){return new LocalHidden(phoneNo);}
    @PostMapping("/localConditionalCtor") void localConditionalCtor(@RequestParam String phoneNo,@RequestParam boolean flag){LocalBean x=new LocalBean(flag?phoneNo:"fixed");logger.info(x.getPhone());}
    @PostMapping("/localEncodedSetter") void localEncodedSetter(@RequestParam String phoneNo){LocalBean x=new LocalBean("fixed");x.setPhone(Base64.getEncoder().encodeToString(phoneNo.getBytes()));logger.info(x.getPhone());}
    @PostMapping("/constant") void constant(@RequestBody FixedDto body){logger.info(body.getPhone());}
    @PostMapping("/externalWrite") void externalWrite(@RequestBody MutableRequest body,@RequestParam String phoneNo){
        MutableRequest alias=body;
        alias.phone=phoneNo;
        logger.info(body.phone);
    }
    @PostMapping("/externalClear") void externalClear(@RequestBody MutableRequest body){
        body.phone=null;
        logger.info(body.getPhone());
    }
    @PostMapping("/externalCall") void externalCall(@RequestBody MutableRequest body,@RequestParam String phoneNo){
        body.setPhone(phoneNo);
        logger.info(body.getPhone());
    }
    @PostMapping("/externalExceptionalWrite") void externalExceptionalWrite(@RequestBody MutableRequest body,@RequestParam String phoneNo){
        try{body.writeAndThrow(phoneNo);}catch(IllegalStateException failure){logger.info(body.getPhone());}
    }
    @PostMapping("/externalAliasingUnknown") void externalAliasingUnknown(@RequestBody ContactPair body){
        body.left.phone="fixed";
        logger.info(body.right.phone);
    }
    @PostMapping("/externalAliasedGeneric") void externalAliasedGeneric(@RequestBody ContactPair body,@RequestParam String phoneNo){
        Contact left=body.left;
        if(left!=null){
            writeThroughBound(left,phoneNo);
            logger.info(left.phone);
            logger.info(body.right.phone);
            logger.info(body.right.getScore());
        }
    }
    @PostMapping("/externalAliasedGenericThrow") void externalAliasedGenericThrow(@RequestBody ContactPair body,@RequestParam String phoneNo){
        Contact left=body.left;
        if(left!=null){
            try{writeThroughBoundAndThrow(left,phoneNo);}
            catch(IllegalStateException failure){logger.info(left.phone);logger.info(body.right.phone);}
        }
    }
    private static <T extends Contact> void writeThroughBound(T target,String value){target.phone=value;}
    private static <T extends Contact> void writeThroughBoundAndThrow(T target,String value){target.phone=value;throw new IllegalStateException();}
    @PostMapping("/boundedThrow") void boundedThrow(@RequestBody MutableRequest body,@RequestParam String phoneNo,
            @RequestParam RuntimeException failure){
        if(body==null)return;
        try{writeAndRethrow(body,phoneNo,failure);}
        catch(Exception caught){logger.info(body.phone);}
    }
    private static <E extends RuntimeException> void writeAndRethrow(MutableRequest target,String value,E failure){
        target.phone=value;
        throw failure;
    }
    @PostMapping("/genericOverloadBody") void genericOverloadBody(@RequestBody MutableRequest body,
            @RequestParam String phoneNo,@RequestParam String email){
        if(body==null)return;
        GenericWriter<String> writer=new GenericWriter<String>(body);
        writer.write(phoneNo,email);
        logger.info(body.phone);
    }
    @PostMapping("/genericOverloadConstructor") void genericOverloadConstructor(@RequestBody MutableRequest body,
            @RequestParam String phoneNo,@RequestParam String email){
        if(body==null)return;
        GenericWriter<String> writer=new GenericWriter<String>(body);
        writer.construct(phoneNo,email);
        logger.info(body.phone);
    }
    @PostMapping("/numericConditional") void numericConditional(@RequestBody MutableRequest body,
            @RequestParam String phoneNo,@RequestParam String email){
        if(body==null)return;
        new NumericChoice(body,true?1:unselectedNumber(),phoneNo,email);
        logger.info(body.phone);
    }
    private static double unselectedNumber(){throw new IllegalStateException();}
    @PostMapping("/numericConditionalUnbox") void numericConditionalUnbox(@RequestBody MutableRequest body,
            @RequestParam String phoneNo,@RequestParam String email){
        if(body==null)return;
        Double missing=null;
        try{new NumericChoice(body,true?missing:2.0,phoneNo,email);}
        catch(NullPointerException ex){body.phone=email;}
        logger.info(body.phone);
    }
    @PostMapping("/boxedShiftOverload") void boxedShiftOverload(@RequestBody MutableRequest body,
            @RequestParam String phoneNo,@RequestParam String email){
        if(body==null)return;
        Integer value=2;
        chooseShift(value<<33L,body,phoneNo,email);
        logger.info(body.phone);
    }
    @PostMapping("/boxedUnaryException") void boxedUnaryException(@RequestBody MutableRequest body,
            @RequestParam String phoneNo,@RequestParam String email){
        if(body==null)return;
        Integer value=null;
        try{chooseShift(~value,body,phoneNo,email);}
        catch(NullPointerException expected){body.phone=email;}
        logger.info(body.phone);
    }
    private static void chooseShift(int result,MutableRequest body,String phone,String email){
        if(result==4)body.phone=email;
    }
    private static void chooseShift(long result,MutableRequest body,String phone,String email){body.phone=phone;}
    @PostMapping("/namedConditionalConstant") void namedConditionalConstant(@RequestBody MutableRequest body,
            @RequestParam String phoneNo,@RequestParam String email){
        if(body==null)return;
        final short base=126;
        final int limit=base+(int)1L;
        new NarrowChoice(body,true?limit:(byte)0,phoneNo,email);
        logger.info(body.phone);
    }
    @PostMapping("/overflowConditionalConstant") void overflowConditionalConstant(@RequestBody MutableRequest body,
            @RequestParam String phoneNo,@RequestParam String email){
        if(body==null)return;
        final int overflow=2147483647+1;
        chooseOverflow(true?overflow:(byte)0,body,phoneNo,email);
        logger.info(body.phone);
    }
    private static void chooseOverflow(byte result,MutableRequest body,String phone,String email){body.phone=phone;}
    private static void chooseOverflow(int result,MutableRequest body,String phone,String email){
        if(result==-2147483648)body.phone=email;
    }
    @PostMapping("/runtimeConditionalInt") void runtimeConditionalInt(@RequestBody MutableRequest body,
            @RequestParam String phoneNo,@RequestParam String email){
        if(body==null)return;
        int runtime=126;
        final int limit=runtime+1;
        chooseRuntime(true?limit:(byte)0,body,phoneNo,email);
        logger.info(body.phone);
    }
    private static void chooseRuntime(byte result,MutableRequest body,String phone,String email){body.phone=phone;}
    private static void chooseRuntime(int result,MutableRequest body,String phone,String email){
        if(result==127)body.phone=email;
    }
    @PostMapping("/qualifiedCondition") void qualifiedCondition(@RequestBody MutableRequest body,
            @RequestParam String phoneNo,@RequestParam String email){
        if(body==null)return;
        ConditionWriter writer=new ConditionWriter();
        if(writer.publish(body,email))logger.info(body.phone);
        else logger.info(phoneNo);
    }
    @PostMapping("/boxedConditionException") void boxedConditionException(@RequestBody MutableRequest body,
            @RequestParam String phoneNo,@RequestParam String email){
        if(body==null)return;
        try{if(missingCondition())body.phone=phoneNo;}
        catch(NullPointerException expected){body.phone=email;}
        logger.info(body.phone);
    }
    private static Boolean missingCondition(){return null;}
    @PostMapping("/factoryVarOverload") void factoryVarOverload(@RequestBody MutableRequest body,
            @RequestParam String phoneNo,@RequestParam String email){
        if(body==null)return;
        var value=makeChoiceInput();
        chooseVar(value,body,phoneNo,email);
        logger.info(body.phone);
    }
    @PostMapping("/conditionalVarOverload") void conditionalVarOverload(@RequestBody MutableRequest body,
            @RequestParam String phoneNo,@RequestParam String email){
        if(body==null)return;
        var value=true?new VarSubtype():new VarBase();
        chooseVar(value,body,phoneNo,email);
        logger.info(body.phone);
    }
    @PostMapping("/switchVarOverload") void switchVarOverload(@RequestBody MutableRequest body,
            @RequestParam String phoneNo,@RequestParam String email){
        if(body==null)return;
        var value=switch(1){
            case 1 -> {VarSubtype local=new VarSubtype();yield local;}
            default -> new VarBase();
        };
        chooseVar(value,body,phoneNo,email);
        logger.info(body.phone);
    }
    @PostMapping("/switchNumericPromotion") void switchNumericPromotion(@RequestBody MutableRequest body,
            @RequestParam String phoneNo,@RequestParam String email){
        if(body==null)return;
        final int limit=127;
        var selected=switch(1){case 1 -> {yield limit;} default -> (byte)0;};
        chooseSwitchNumber(selected,body,phoneNo,email);
        logger.info(body.phone);
    }
    private static void chooseSwitchNumber(byte number,MutableRequest body,String phone,String email){
        if(number==127)body.phone=email;
    }
    private static void chooseSwitchNumber(int number,MutableRequest body,String phone,String email){body.phone=phone;}
    @PostMapping("/switchInvocation") void switchInvocation(@RequestBody MutableRequest body,
            @RequestParam String phoneNo,@RequestParam String email){
        if(body==null)return;
        Integer boxed=7;
        chooseSwitchArgument(switch(1){case 1 -> boxed;default -> boxed;},body,phoneNo,email);
        logger.info(body.phone);
    }
    private static void chooseSwitchArgument(Integer number,MutableRequest body,String phone,String email){body.phone=email;}
    private static void chooseSwitchArgument(int number,MutableRequest body,String phone,String email){body.phone=phone;}
    @PostMapping("/switchInvocationUnbox") void switchInvocationUnbox(@RequestBody MutableRequest body,
            @RequestParam String phoneNo,@RequestParam String email){
        if(body==null)return;
        Integer boxed=null;
        long selected=acceptSwitchLong(switch(1){case 1 -> {
            try{yield boxed;} catch(NullPointerException missing){yield 7L;}
        } default -> 2L;});
        if(selected==7L)logger.info(email);else logger.info(phoneNo);
    }
    private static long acceptSwitchLong(long value){return value;}
    @PostMapping("/switchConstructor") void switchConstructor(@RequestParam String phoneNo,@RequestParam String email){
        Integer boxed=null;
        SwitchLong value=new SwitchLong(switch(1){case 1 -> {
            try{yield boxed;} catch(NullPointerException missing){yield 7L;}
        } default -> 2L;});
        if(value.get()==7L)logger.info(email);else logger.info(phoneNo);
    }
    @PostMapping("/switchImplicitConstructor") void switchImplicitConstructor(@RequestParam String phoneNo,@RequestParam String email){
        SwitchCarrier value=new SwitchCarrier(switch(1){case 1 -> email;default -> new VarBase();});
        logger.info(value.value());
    }
    @PostMapping("/switchNestedResult") void switchNestedResult(@RequestParam String phoneNo,@RequestParam String email){
        Integer boxed=null;
        long selected=switch(1){case 1 -> {
            try{yield switch(2){case 2 -> boxed;default -> 2L;};}
            catch(NullPointerException missing){yield 7L;}
        } default -> 2L;};
        if(selected==7L)logger.info(email);else logger.info(phoneNo);
    }
    @PostMapping("/switchCondition") void switchCondition(@RequestParam String phoneNo,@RequestParam String email){
        Boolean boxed=null;
        try{
            if(switch(1){case 1 -> {yield boxed;} default -> boxed;})logger.info(phoneNo);
        }catch(NullPointerException missing){logger.info(email);}
    }
    @PostMapping("/switchNullSelector") void switchNullSelector(@RequestParam String phoneNo,@RequestParam String email){
        try{
            switch(phoneNo){case "fixed" -> logger.info(phoneNo); default -> {}}
        }catch(NullPointerException missing){logger.info(email);}
    }
    @PostMapping("/switchNullLabel") void switchNullLabel(@RequestParam String phoneNo,@RequestParam String email){
        String selected=switch(phoneNo){case null -> email; default -> phoneNo;};
        logger.info(selected);
    }
    @PostMapping("/switchBoxedSelector") void switchBoxedSelector(@RequestParam String phoneNo,@RequestParam String email){
        Integer key=7;
        String selected=switch(key){case 7 -> email; default -> phoneNo;};
        logger.info(selected);
    }
    @PostMapping("/switchComputedSelector") void switchComputedSelector(@RequestParam String phoneNo,@RequestParam String email){
        int cursor=0;
        String selected=switch(cursor++ +1){case 1 -> email; default -> phoneNo;};
        if(cursor==1)logger.info(selected);else logger.info(phoneNo);
    }
    @PostMapping("/switchCaseFacts") void switchCaseFacts(@RequestParam int key,@RequestParam String phoneNo,@RequestParam String email){
        switch(key){
            case 7 -> {if(key==7)logger.info(email);else logger.info(phoneNo);}
            default -> {if(key!=7)logger.info(email);else logger.info(phoneNo);}
        }
    }
    @PostMapping("/switchStringChoice") void switchStringChoice(@RequestParam boolean choice,@RequestParam String phoneNo,@RequestParam String email){
        String selected=switch(choice?"first":"second"){
            case "first","second" -> email;
            default -> phoneNo;
        };
        logger.info(selected);
    }
    @PostMapping("/switchYieldUnbox") void switchYieldUnbox(@RequestBody MutableRequest body,
            @RequestParam String phoneNo,@RequestParam String email){
        if(body==null)return;
        Integer boxed=null;
        var selected=switch(1){
            case 1 -> {
                try{yield boxed;}
                catch(NullPointerException missing){yield 7L;}
            }
            default -> 2L;
        };
        if(selected==7L)logger.info(email);else logger.info(phoneNo);
    }
    @PostMapping("/diamondVar") void diamondVar(@RequestParam String phoneNo){
        var value=new DiamondValue<>(phoneNo);
        logger.info(value.get());
    }
    @PostMapping("/diamondAssignment") void diamondAssignment(@RequestParam String phoneNo){
        DiamondValue<String> value=null;
        value=new DiamondValue<>(phoneNo);
        logger.info(value.get());
    }
    @PostMapping("/diamondInvocation") void diamondInvocation(@RequestParam String phoneNo){
        logger.info(consumeDiamond(new DiamondValue<>(phoneNo)));
    }
    private static CharSequence consumeDiamond(DiamondValue<CharSequence> value){return value.get();}
    private static CharSequence consumeDiamond(String value){return null;}
    @PostMapping("/diamondParentTarget") void diamondParentTarget(@RequestParam String phoneNo){
        DiamondView<CharSequence> value=new DiamondViewImpl<>(phoneNo);
        logger.info(value.read());
    }
    @PostMapping("/diamondReturn") void diamondReturn(@RequestParam String phoneNo){
        var value=diamondValue(phoneNo);
        logger.info(value.get());
    }
    private static <T> DiamondValue<T> diamondValue(T value){return new DiamondValue<>(value);}
    @PostMapping("/diamondRecord") void diamondRecord(@RequestParam String phoneNo){
        var value=new DiamondRecord<>(phoneNo);
        logger.info(value.item());
    }
    @PostMapping("/diamondExpandedVarargs") void diamondExpandedVarargs(@RequestParam String phoneNo){
        var value=new DiamondVarargs<>(phoneNo);
        logger.info(value.first());
    }
    @PostMapping("/diamondFixedVarargs") void diamondFixedVarargs(@RequestParam String phoneNo){
        String[] values={phoneNo};
        var value=new DiamondVarargs<>(values);
        logger.info(value.first());
    }
    @PostMapping("/diamondOverload") void diamondOverload(@RequestParam String phoneNo){
        var value=new DiamondOverload<>(phoneNo,"tag");
        logger.info(value.get());
    }
    @PostMapping("/diamondPhase") void diamondPhase(@RequestParam String phoneNo){
        var value=new DiamondPhase<>(phoneNo,1);
        logger.info(value.get());
    }
    @PostMapping("/diamondGenericConstructor") void diamondGenericConstructor(@RequestParam String phoneNo){
        var value=new DiamondGenericConstructor<>(phoneNo);
        logger.info(value.get());
    }
    @PostMapping("/diamondCompetingGeneric") void diamondCompetingGeneric(@RequestParam String phoneNo){
        var value=new DiamondCompetingGeneric<>(phoneNo,"tag");
        logger.info(value.get());
    }
    @PostMapping("/diamondShadowedVariable") void diamondShadowedVariable(@RequestParam String phoneNo){
        var value=new DiamondShadowedVariable<>(phoneNo);
        logger.info(value.get());
    }
    @PostMapping("/diamondBoundRejection") void diamondBoundRejection(@RequestParam String phoneNo,@RequestParam String email){
        var value=new DiamondBoundRejection<>(phoneNo,email);
        logger.info(value.get());
    }
    @PostMapping("/recordCondition") void recordCondition(@RequestParam String phoneNo,@RequestParam String email){
        RecordCondition gate=new RecordCondition(true);
        if(gate.open())logger.info(email);
        else logger.info(phoneNo);
    }
    @PostMapping("/recordPatternScalar") void recordPatternScalar(@RequestParam String phoneNo,@RequestParam String email){
        Object value=new RecordCondition(true);
        if(value instanceof RecordCondition(var open)&&open)logger.info(email);else logger.info(phoneNo);
    }
    @PostMapping("/recordPatternNull") void recordPatternNull(@RequestParam String phoneNo,@RequestParam String email){
        Object value=new SwitchCarrier(null);
        if(value instanceof SwitchCarrier(var component)&&component==null)logger.info(email);else logger.info(phoneNo);
    }
    @PostMapping("/genericVarOverload") void genericVarOverload(@RequestBody MutableRequest body,
            @RequestParam String phoneNo,@RequestParam String email){
        if(body==null)return;
        chooseWithinGeneric(new VarSubtype(),body,phoneNo,email);
        logger.info(body.phone);
    }
    private static VarBase makeChoiceInput(){return new VarSubtype();}
    private static <T extends VarBase> void chooseWithinGeneric(T actual,MutableRequest body,String phone,String email){
        var value=actual;
        chooseVar(value,body,phone,email);
    }
    private static void chooseVar(VarBase value,MutableRequest body,String phone,String email){body.phone=email;}
    private static void chooseVar(VarSubtype value,MutableRequest body,String phone,String email){body.phone=phone;}
    @PostMapping("/constructorGuard") void constructorGuard(@RequestBody MutableRequest body,
            @RequestParam boolean useEmail,@RequestParam String phoneNo,@RequestParam String email){
        if(body==null)return;
        new GuardedChoice(body,useEmail,phoneNo,email);
        if(useEmail)logger.info(body.phone);
    }
    @PostMapping("/delegatedGuard") void delegatedGuard(@RequestBody MutableRequest body,
            @RequestParam boolean usePhone,@RequestParam String phoneNo,@RequestParam String email){
        if(body==null)return;
        new DelegatedChoice(body,usePhone,phoneNo,email);
        if(!usePhone)logger.info(body.phone);
    }
    @PostMapping("/reboundConstructorArgument") void reboundConstructorArgument(@RequestBody MutableRequest body,
            @RequestParam boolean useEmail,@RequestParam String phoneNo,@RequestParam String email){
        if(body==null)return;
        new GuardedChoice(body,useEmail,phoneNo,passAfterAssignment(useEmail=false,email));
        if(!useEmail)logger.info(body.phone);
    }
    private static String passAfterAssignment(boolean reset,String value){return value;}
    @PostMapping("/genericOverloadDelegate") void genericOverloadDelegate(@RequestBody MutableRequest body,
            @RequestParam String phoneNo,@RequestParam String email){
        if(body==null)return;
        new GenericChoice<String>(body,phoneNo,email);
        logger.info(body.phone);
    }
    @PostMapping("/capturedCarrier") void capturedCarrier(@RequestBody Contact body,@RequestParam String phoneNo){
        if(body==null)return;
        Carrier<Contact> exact=new Carrier<Contact>(body);
        Carrier<? extends Contact> captured=exact;
        writeThroughCarrier(captured,phoneNo);
        logger.info(body.phone);
    }
    @PostMapping("/genericRequestDto") void genericRequestDto(@RequestBody Envelope<Contact> body,@RequestParam String phoneNo){
        Contact value=body.item;
        if(value==null)return;
        value.phone=phoneNo;
        logger.info(body.item.phone);
    }
    private static <T extends Contact> void writeThroughCarrier(Carrier<T> carrier,String value){
        T item=carrier.get();
        if(item!=null)item.phone=value;
    }
    @PostMapping("/externalResponse") MutableRequest externalResponse(@RequestBody MutableRequest body,@RequestParam String phoneNo){
        body.phone=phoneNo;
        return body;
    }
    @PostMapping("/externalMapper") void externalMapper(@RequestBody MemberData body,@RequestParam String phoneNo){
        body.contact.phone=phoneNo;
        mapper.save(body);
    }
    @PostMapping("/externalRecursive") void externalRecursive(@RequestBody RecursiveRequest body){
        unknown.changeRecursive(body.next);
        logger.info(body.phone);
    }
    @PostMapping("/externalRecursiveWrite") void externalRecursiveWrite(@RequestBody RecursiveRequest body){
        body.phone="fixed";
        logger.info(body.next.phone);
    }
    @PostMapping("/polyConstructor") void polyConstructor(@RequestParam String phoneNo,boolean flag,Integer other){
        PolyBox result=new PolyBox(flag?phoneNo:other);
        logger.info(result.getValue());
    }
}
class VarBase {}
final class VarSubtype extends VarBase {}
final class DiamondValue<T> {
    private final T value;
    DiamondValue(T value){this.value=value;}
    T get(){return value;}
}
interface DiamondView<T> { T read(); }
final class DiamondViewImpl<T> implements DiamondView<T> {
    private final T value;
    DiamondViewImpl(T value){this.value=value;}
    public T read(){return value;}
}
record DiamondRecord<T>(T item) {}
record RecordCondition(boolean open) {}
record SwitchCarrier(Object value) {}
final class DiamondVarargs<T> {
    private final T item;
    @SafeVarargs DiamondVarargs(T... values){this.item=values[0];}
    T first(){return item;}
}
final class DiamondOverload<T> {
    private final T item;
    DiamondOverload(T item,Object tag){this.item=null;}
    DiamondOverload(T item,String tag){this.item=item;}
    T get(){return item;}
}
final class DiamondPhase<T> {
    private final T item;
    DiamondPhase(T item,Integer selector){this.item=null;}
    DiamondPhase(T item,int selector){this.item=item;}
    T get(){return item;}
}
final class DiamondGenericConstructor<T> {
    private final T item;
    <U extends T> DiamondGenericConstructor(U item){this.item=item;}
    T get(){return item;}
}
final class DiamondCompetingGeneric<T> {
    private final CharSequence item;
    <U extends CharSequence> DiamondCompetingGeneric(U item,Object tag){this.item=null;}
    <V extends CharSequence> DiamondCompetingGeneric(V item,String tag){this.item=item;}
    CharSequence get(){return item;}
}
final class SwitchLong {
    private final long value;
    SwitchLong(long value){this.value=value;}
    long get(){return value;}
}
final class DiamondShadowedVariable<T extends Number> {
    private final CharSequence item;
    <T extends CharSequence> DiamondShadowedVariable(T item){this.item=item;}
    CharSequence get(){return item;}
}
final class DiamondBoundRejection<T extends Number> {
    private final String item;
    DiamondBoundRejection(T item,String other){this.item=other;}
    DiamondBoundRejection(String item,String other){this.item=item;}
    String get(){return item;}
}
final class NarrowChoice {
    NarrowChoice(MutableRequest body,byte result,String phone,String email){if(result==127)body.phone=email;}
    NarrowChoice(MutableRequest body,int result,String phone,String email){body.phone=phone;}
}
final class ConditionWriter {
    Boolean publish(MutableRequest body,String value){body.phone=value;return true;}
}
final class PolyBox {
    private Object value;
    PolyBox(Object value){this.value=value;}
    PolyBox(int other){this.value=null;}
    Object getValue(){return value;}
}
final class MutableRequest {
    public String phone;
    String getPhone(){return phone;}
    void setPhone(String value){phone=value;}
    void writeAndThrow(String value){phone=value;throw new IllegalStateException();}
}
class ContactPair { public Contact left; public Contact right; }
class Envelope<T> { public T item; }
final class GenericWriter<T> {
    private final MutableRequest target;
    GenericWriter(MutableRequest target){this.target=target;}
    void write(T value,String email){choose(value,email);}
    void construct(T value,String email){new Choice(target,value,email);}
    private void choose(Object value,String email){target.phone=email;}
    private void choose(String value,String email){target.phone=value;}
}
class Choice {
    Choice(MutableRequest target,Object value,String email){if(true)target.phone=email;}
    Choice(MutableRequest target,String value,String email){target.phone=value;}
}
final class GenericChoice<T> extends Choice {
    GenericChoice(MutableRequest target,T value,String email){super(target,value,email);}
}
final class NumericChoice {
    NumericChoice(MutableRequest target,Object number,String phone,String email){target.phone=phone;}
    NumericChoice(MutableRequest target,Double number,String phone,String email){if(number==1.0)target.phone=email;}
}
class GuardedChoice {
    GuardedChoice(MutableRequest target,boolean useEmail,String phone,String email){
        if(useEmail)target.phone=email;else target.phone=phone;
    }
}
final class DelegatedChoice extends GuardedChoice {
    DelegatedChoice(MutableRequest target,boolean usePhone,String phone,String email){super(target,!usePhone,phone,email);}
}
final class Carrier<T> {
    private final T item;
    Carrier(T item){this.item=item;}
    T get(){return item;}
}
class RecursiveRequest { public RecursiveRequest next; public String phone; }
class MemberData { public Contact contact; Contact getContact(){return this.contact;} }
class Contact {
    @JsonProperty("phone_no") public String phone;
    @JsonProperty("credit_score") private int score;
    String getPhone(){return this.phone;}
    int getScore(){return score;}
    void change(){phone="fixed";}
}
class Worker {Cache cache;void send(Contact contact){cache.put("test",contact.getScore());}}
interface Unknown {void change(MemberData body);void changeContact(Contact contact);void changeRecursive(RecursiveRequest request);String result();}
class Wrapper {Wrapper(MemberData input){input.contact=null;}}
class StaticDto {static String phoneNo;static String getPhone(){return phoneNo;}}
class IgnoredDto {@JsonIgnore String phoneNo;String getPhone(){return phoneNo;}}
class ReadOnlyDto {@JsonProperty(access=JsonProperty.Access.READ_ONLY) String phoneNo;String getPhone(){return phoneNo;}}
class CollisionDto {@JsonProperty("phone_no") String phoneNo;@JsonProperty("phone_no") String other;String getPhone(){return phoneNo;}}
class CustomDto {String phoneNo;@JsonProperty("other") String getPhone(){return phoneNo;}}
class FixedDto {String phoneNo;String getPhone(){return "fixed";}}

interface Mapper {void saveLocal(@Param("data") LocalBean bean);void save(@Param("data") MemberData input);void saveAlias(@Param("data") MemberData input);void saveOther(@Param("data") OtherDto input);}
class OtherDto {public String phoneNo; public String getPhoneNo(){return "fixed";}}

class LocalBean {
    public String phone;
    LocalBean(String p){this.phone=p;}
    public String getPhone(){return this.phone;}
    public void setPhone(String p){this.phone=p;}
    public void custom(String p){this.phone=p;this.phone="fixed";}
}
class LocalFactory {static String read(LocalBean b){return b.getPhone();}static LocalBean create(String p){return new LocalBean(p);}}
class OverloadedBean {public String phone;OverloadedBean(String p){this.phone=p;}OverloadedBean(int p){}String getPhone(){return phone;}}
class CreditBean {public int score;}

class LocalEnvelope {@JsonProperty("result") public String value; LocalEnvelope(String p){this.value=p;}}
class LocalHidden {@JsonIgnore public String value; LocalHidden(String p){this.value=p;}}
