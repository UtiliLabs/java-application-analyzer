package fixture;

import org.springframework.web.bind.annotation.*;
import org.springframework.kafka.core.KafkaTemplate;
import org.springframework.jms.core.JmsTemplate;
import org.springframework.amqp.rabbit.core.RabbitTemplate;
import org.springframework.cache.Cache;
import org.springframework.data.redis.core.ValueOperations;
import java.util.Base64;

/** 합성 입력: 브로커 및 캐시 연결 없이 소스만 분석한다. */
@RestController
class Api {
    KafkaTemplate<String,String> kafka;
    KafkaTemplate<String,Integer> creditKafka;
    JmsTemplate jms;
    RabbitTemplate rabbit;
    Cache cache;
    ValueOperations<String,String> redis;
    Service service;
    @PostMapping("/kafka") void kafka(@RequestParam String phoneNo) { kafka.send("test",phoneNo); }
    @PostMapping("/kafkaKey") void kafkaKey(@RequestParam String phoneNo) { kafka.send("test",phoneNo,"fixed"); }
    @PostMapping("/kafkaTopic") void kafkaTopic(@RequestParam String phoneNo) { kafka.send(phoneNo,"fixed"); }
    @PostMapping("/default") void defaultSend(@RequestParam String phoneNo) { kafka.sendDefault(phoneNo); }
    @PostMapping("/jms") void jms(@RequestParam String phoneNo) { jms.convertAndSend("test",phoneNo); }
    @PostMapping("/rabbit") void rabbit(@RequestParam String phoneNo) { rabbit.convertAndSend("test","route",phoneNo); }
    @PostMapping("/cache") void cache(@RequestParam String phoneNo) { cache.put("test",phoneNo); }
    @PostMapping("/cacheKey") void cacheKey(@RequestParam String phoneNo) { cache.put(phoneNo,"fixed"); }
    @PostMapping("/cacheRead") void cacheRead(@RequestParam String phoneNo) { cache.get(phoneNo); }
    @PostMapping("/redis") void redis(@RequestParam String phoneNo) { redis.set("test",phoneNo); }
    @PostMapping("/encoded") void encoded(@RequestParam String phoneNo) { kafka.send("test",Base64.getEncoder().encodeToString(phoneNo.getBytes())); }
    @PostMapping("/branch") void branch(@RequestParam String phoneNo,@RequestParam boolean flag) { if(flag) service.send(phoneNo); }
    @PostMapping("/shadow") void shadow(@RequestParam String phoneNo, Fake kafka) { kafka.send("test",phoneNo); }
    @PostMapping("/fixed") void fixed(@RequestParam String phoneNo) { kafka.send("test","fixed"); }
    @PostMapping("/unknown") void unknown(@RequestParam String id) { cache.put("test",id); }
    @PostMapping("/credit") void credit(@RequestParam int creditScore) { creditKafka.send("test",creditScore); }
    @PostMapping("/same") void same(@RequestParam String phoneNo) { kafka.send("test",phoneNo,phoneNo); }
    @PostMapping("/overload") void overload(@RequestParam String phoneNo) { jms.convertAndSend(phoneNo, new Object()); }
}
class Service { Cache cache; void send(String value) { cache.put("test",value); } }
class Fake { void send(String target,String value) {} }
