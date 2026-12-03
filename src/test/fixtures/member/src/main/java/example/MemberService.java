package example;

class MemberRequest { public String name; public String phone; }
class MemberResponse { public String name; public String phone; MemberResponse(String n, String p) { name=n; phone=p; } }
class Member { String name; String phone; }
interface MemberMapper { Member find(long id); void save(String name, String phone); }
interface ExternalClient { void verify(String phone); }
class MemberService {
    MemberMapper mapper;
    ExternalClient client;
    MemberResponse find(long id) {
        Member member=mapper.find(id);
        client.verify(member.phone);
        return new MemberResponse(member.name, mask(member.phone));
    }
    MemberResponse create(MemberRequest request) {
        mapper.save(request.name, request.phone);
        return new MemberResponse(request.name, mask(request.phone));
    }
    static String mask(String value) { return "****"; }
}
