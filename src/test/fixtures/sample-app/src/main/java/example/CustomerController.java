package example;

import org.springframework.web.bind.annotation.*;
import io.swagger.v3.oas.annotations.media.Schema;

/** 합성 고객 조회 예시. 실제 업무 시스템이나 고객 데이터를 포함하지 않는다. */
@RestController
@RequestMapping("/customers")
class CustomerController {
    /** 고객 신용정보 조회 */
    @GetMapping("/{customerId}/credit")
    CustomerResponse credit(@PathVariable("customerId") long customerId) {
        return null;
    }

    /** 페이지 크기 확인 */
    @GetMapping("/page")
    int page(@RequestParam("pageSize") int pageSize) {
        return pageSize;
    }
}

/** 응답 필드와 보호정보 분류를 확인하기 위한 합성 DTO. */
class CustomerResponse {
    @Schema(description = "신용점수")
    int creditScore;
    @Schema(description = "휴대전화번호")
    String phoneNo;
}
