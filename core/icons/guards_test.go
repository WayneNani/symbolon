package icons

import (
	"bytes"
	"errors"
	"image/color"
	"strings"
	"testing"

	"github.com/WayneNani/symbolon/core/cbor"
	"github.com/WayneNani/symbolon/core/items"
)

// Tests that pin each guard on its own: inputs that only the guard under test refuses, boundary values, and
// allocation checks for size limits whose decoder would refuse the same input with the same error.

// TestPunycodeVectors compares the encoder with Python's punycode codec (RFC 3492) on pseudo-random labels of
// mixed scripts, long enough to reach every branch of the bias adaptation and the digit loop.
func TestPunycodeVectors(t *testing.T) {
	cases := []struct{ in, want string }{
		{"\U00005b571\U00003048", "1-97t166n"},
		{"\U000003b6\U000003b3\U00005b57\U000000f8\U0000672c-\U00008a9e\U000000f10\U000000f1\U00000430\U000003b1\U000000e7", "-0-5ia2bb2b878aka0a04j4169ctx3ank0h"},
		{"\U000003b1\U000000e5b\U000065e5\U0001f600\U000000fcy", "by-xia7gs8n1z8rok7y"},
		{"1\U00004e2d\U00000433\U000003b5\U0000ffffy0\U00000430b0\U0000672c\U0000ffff\U00000431", "1y0b0-19d77fkal3940qlq7bpi5wga"},
		{"\U00000432\U000000ff\U000000e5\U000065e5\U00003048\U000000e4\U0001f680\U00000430\U000000e9\U00004e2d\U000065e5\U0000ffff0\U000000df\U000003b5\U000000fc99\U0001f680\U00004f8b0\U00006587\U00000800\U00000433a\U00000433", "0990a-lqa7ah1byo1a744fusbya1ab256n964ouywegzf3w3kyxbfa41975g43h4bla"},
		{"\U00008a9e1\U00005b57\U00000434\U00003048\U00004f8b\U000003b4\U00000431\U00004e2d\U000000f6a\U000000e8zb\U00000433\U000003b5\U000004321\U00000100\U00000800\U00000080\U000000f19\U00000434\U000000f8\U00000432\U000003b6\U000000f8\U000000e4\U00000433\U00000432", "1azb19-fa51f4a8g2b6aa1iu70cvax51tzagdjmdp283wvs2wq6mg6jirm6g0jsq"},
		{"\U000000e5\U00000100cy\U000000df\U000000e5\U00000100\U000004300\U00000433y\U00000433\U00003048\U00000432\U000000ffb\U000000f6\U00000431\U00000080\U000000e7", "cy0yb-fa57dnbdy7n5dge453jvanqb4186t"},
		{"z9\U000000e4\U00000431\U000000f8", "z9-wia4fy9r"},
		{"1\U000000fc\U0001f600\U00000434\U00000100y\U00000431\U00000080\U0001f680-a\U000003b5\U0001f600\U00000080\U000000f8\U0001f680c\U000065e5\U00004e2d\U0000672c\U000003b3\U000000f1\U000000df\U000000f1\U00003048\U000003b1xb\U000000e7\U00000080", "1y-acxb-cacd65h2c0fb5hscxdt34e8azb08u2b0433nw6tfe61e76gq4030aia228aga"},
		{"y\U000000fc\U000000f8\U00005b57\U00000433\U000030489\U000003b1\U00003048\U000000f1\U00006587\U00000800\U0000ffff\U000000e5", "y9-zia1c7ax769bx3ak4wg88hca5833k4x1aw656b"},
		{"\U000000f8\U00000080\U00003048\U000065e5\U00000431\U00000434x\U000000e9-c\U000004331\U00003048\U0000672c0\U000000f1\U00000800\U00000433\U000007ff\U000003b5\U00000100\U000003b1\U000003b2\U000003b4\U000000f6\U00000432\U000003b2\U0000ffff0\U0001f680\U000000ff\U000000ff\U00005b57\U00000432", "x-c100-a55fgc6bn8gak944hqab8ap68v8aeidq963wza9389zia02814aqmmciti1l13kbrb4c"},
		{"\U0001f600c\U000003b4z\U000003b1\U00000431\U000003b4\U00000433\U0000672c\U0000ffff\U000003b4c\U000000f8\U000000f1\U000000e7z\U000000e9\U000003b6c\U000000e4\U000000e4\U00000434\U000000ff\U00000800\U000065870\U00000800", "czczc0-fuaaxv9f0dwe459bibca6b11pgb6a994sba44758ckuia2015h9b95b"},
		{"\U00003048zc\U0000672c\U00000431c\U00000800\U000001009\U0001f600\U000003b1\U000000e8\U00004e2d\U0000ffff\U00004e2dc\U000000e7\U000000fc-\U000000e8\U000000f81\U0000672c\U000004329y\U000007ff\U00000432\U000000e5\U00006587\U000003b6\U0000672c\U000000e9\U000003b30\U00000100\U000000e8\U000000f19", "zcc9c-19y09-58avmdfp0m3e7czdo749mzbzdu0qebc033zpa18703ak65ga9734rm9lqai07779lj8j9c"},
		{"\U00000433\U00006587\U000000e9\U00006587\U00000432\U000000e5x\U0000672c\U000004321\U000000fc\U0001f600y\U00004f8b9\U000003b5\U00005b57\U000000e7\U00004f8b\U000003b3\U00000432x\U00005b57", "x1y9x-lrask8o21zua70mcahc03791ada2745cfa6523cba973gn890v"},
		{"b\U000065e5\U000000e9\U000000ff\U000000e5\U00006587\U000000e80\U000003b6\U00000430\U0001f6809\U000007ff\U00004e2d\U000000e9-\U00000433\U000000f6\U00000800\U00008a9e\U00000434z\U000000e7\U000003b6\U00000432\U0000672cy\U000065e5", "b09-zy-iuaueie1noe567bga95qgbnu925qza93360bhizdm3bwa416f172x7hx5f"},
		{"\U000000e8", "8ca"},
		{"\U000000e7\U000000e8\U00004f8b\U000000e4\U00005b57\U000003b6", "4cafd78zi71l01o"},
		{"\U00000433\U00000431b90\U000000f6\U00000431b\U000000e7\U0001f600\U00004f8b\U00008a9e\U000003b2\U000000e8\U000000e5\U000000f6y", "b90by-prani7je118emqbeaw24400ans9g97q3c"},
		{"\U000000e5b1yx\U000000ffz\U00004e2d\U00000433ycz\U000003b5\U000007ff\U00004f8b\U000000e5\U000003b4\U000003b2\U000000e7-1\U00008a9exc\U000003b4\U000000f61\U0001f680\U000003b2\U00004f8b\U000003b3\U000000f1\U00000800\U0001f680\U00000433", "b1yxzycz-1xc1-ofbi6a6nnd1hz98chawngq683asa513yib72206bg4iama66101cvr99ffa"},
		{"\U00004e2d\U0001f680\U000065e5\U000000dfc\U00008a9e\U000000e4", "c-pfaq1520fp1yaxb0cyk20b"},
		{"\U000065e5\U000003b5\U000003b1b\U000000df\U00004e2d\U00004f8byb\U0000ffff\U00004f8b\U000000e9\U000000ff\U00008a9e\U000000f6\U000000f6\U000000e4\U0001f680", "byb-5ka1a3a5ga3f957aibx017o9ydca5396f61uge9ushj14a"},
		{"\U000000e4\U00000800\U00004e2dy\U000000fc\U000000f10\U000000e4\U00000080\U00004f8b\U00005b57\U00003048\U00000430\U000000df\U00004e2dy\U00008a9e\U00005b57\U00000431\U000003b3\U00008a9e\U000000fc\U000003b1\U00005b57-", "y0y--ca48c5ac9iveg034fya16ora407m4r5nwpueja011e9r3efae08510ada"},
		{"\U000000fcac\U000007ff\U000000f1\U000000e5\U000007ff\U00000431\U00000433\U000000f6\U000007ff\U000007ff\U00004e2dy\U000007ff\U0001f680\U000003b6\U00003048b\U000065e5\U0001f600\U00000080\U00000100\U00000432\U0000672c\U000000f1\U00005b57\U000000ff\U000065e5\U000000e7\U00000432\U000003b5\U000065e5\U000003b10\U000004349\U00004e2d", "acyb09-ea91fva9ge0d2d7bn141i6bl84u0adl1b582scadab29101avozgra5498hq18cgad878igz538a37da"},
		{"\U000003b6-x\U000007ff\U000003b6\U00008a9e\U000000df\U000000e80z\U000003b3\U000000ff-\U00000434\U000003b6\U000003b4\U0001f6800\U00003048\U0000672c\U00000434c-\U00006587b\U000000ff\U00000434\U000000e4\U000003b2\U00004f8b\U00000432-\U000000e79\U000000f8", "-x0z-0c-b-9-w6a6ezbf1yzdf442klax8ach222ahbde552zci0zvsnhp9qf3llny70aktp2h"},
		{"\U000000e5\U00005b57\U00004f8b\U000003b5\U000000f8\U0001f600\U000003b6\U000003b5\U000000ffb\U000000e9\U00006587\U000000fc\U000003b4\U000000e4\U000000fca9\U000000ff\U0001f600c\U000000f8", "ba9c-loae3a2jg9ab5ah118gjabq54506ao3sbsu3bpr27kna"},
		{"\U000003b3\U00005b57\U0000ffff\U000003b2\U00000434", "nxab20bi29zzbui"},
		{"\U00004e2d\U000003b6\U00000430\U00000433\U00000434yy\U0000672c\U000003b3\U000003b4-\U000000fc\U000000f8-\U000003b4\U000000e7\U00005b57\U000003b5\U00004f8b\U000003b2\U000000f6\U000003b1\U000003b3\U0000672c", "yy---3oa4gl5a553diafieeqf88rtbt05898ap9fi06ei40cpa"},
		{"c\U00000431\U00000433\U000000e7\U0001f680\U00003048\U00000080z\U00000432z\U000003b1\U00004f8bc\U00005b579\U0001f600\U0000672c\U000000df\U000003b49\U00006587\U0001f600\U000003b6\U00000432\U000000f1\U00000100\U000003b1\U000000f6\U00006587\U000007ff\U00004e2d\U000000e8\U00004f8b", "czzc99-ba87e7br2huc7g023bga8b9az2rwaii515swy5sj7tfwehoa0462fsvzcga337joj232afa123b"},
		{"\U000000e4\U00000433", "4ca80o"},
		{"\U000000df\U000003b1\U000000e7\U0001f600\U000000e5a\U000003b4\U000004319\U000003b1\U00005b579\U00000100\U000000f6\U000065871\U00000432c\U000000e7\U000003b3\U000000f1\U0000672c\U000000e5\U00000800\U000000e7\U000000f1\U000000ff9\U00006587y\U000003b4\U0001f600\U00003048\U000003b4a\U00000100\U00000430\U000000e5", "a991c9ya-pya4dfdpgb2nc7f0ilam352mea8cqqa885aia0b075ykx9zv6qkunqcma362m1x117a1a"},
		{"\U00000432\U000000f6\U00000434\U00000433\U000000e9\U000003b2\U00004f8b\U000000f8x\U00005b57\U000000e8\U000003b41\U000003b4\U00000432y\U00000100\U000000e8\U00000433", "x1y-6lacb4gra0fs69azab34njagmd38285ar3sb"},
		{"\U00008a9e-0\U000000f1\U00000431\U000003b6\U00000100\U0000ffff\U00000431\U0000672c\U000000e411\U000003b21\U000000df\U000003b2\U00005b57-\U00000100-\U0001f600\U000003b5\U00004e2d\U00004f8b\U000000e5\U000003b2\U000000e8\U00000100-", "-0111----uya0cr0byhvjgd638icae2dj91yca58656b9ehaj36fp08c8nul6m90axkg2c"},
		{"\U00000434\U00004f8b\U00000080a\U00004e2d1\U0001f600\U000000809\U00000430\U0001f680\U00000430\U00005b57c\U00005b57\U00000100z\U00003048z\U00006587\U000000df\U000003b1\U00006587\U00004e2d\U000003b2\U00000800\U0000672c\U000003b3\U000000f6\U00000431", "a19czz-ac37fugzds70bnao18pa0a1b025mp73qtg5ema841fdt0fba6298dca509iv6030a2eda"},
		{"\U000000fc\U000000ff\U000000f6\U000003b6\U00004e2d\U00000432\U000000f6\U0001f600\U00000434\U00000432y\U00000432\U00000434\U00000433\U000007ff\U0000672c", "y-0gaawp582b2yababkhd837jfq3vym0cctt7e"},
		{"\U000000e9\U000004320\U00000080b\U00004f8b\U000000e8\U00000080\U0000ffff\U00005b57-\U000000ff\U000003b4\U000003b4\U000003b3a\U00000432\U000000e5\U000000f6\U00000434\U00008a9e\U000003b1\U00000433\U00000800\U000000fc\U000000e51\U000000e9\U00000432\U00004f8b\U00005b57\U00006587\U00000431\U000003b3\U000003b3\U000003b1\U000065e59\U00005b571", "0b-a191-bab62ha5ajk6qsd1b876gea5aiama842ahalhy2a8421azn12cua5773htaf4067gg6c7863cng38a"},
		{"\U00000434\U000000e9\U00000434\U000003b4b\U000000e4\U000065e5\U000000fcz\U000003b6\U000003b6\U00000430a\U000003b3\U000000f6z\U000000ffx\U000003b4\U00000100\U000000e9\U0000672c\U00004f8b\U000003b6\U000003b4\U000030480\U000000e5\U000000df\U000003b2z\U00000800b\U00000100\U00000432\U000000e7\U000003b400\U000003b1", "bzazx0zb00-b4a8cs5asg2tydtcvag572mqaotkci3baj800bocvbb0316adq52a5iqisfugeyk"},
		{"9z\U000000f1\U000000fc\U000000e51\U000065871\U00006587\U00004f8b\U000000f8\U00006587\U00005b57\U0000ffffz\U00006587\U00000434a\U00004f8bb", "9z11zab-fxa1i5cwb363fxx9wea0146bec8abacc29910f"},
		{"\U00008a9e", "i42a"},
		{"1\U000000fc\U000000ff\U00000100\U00008a9e\U0001f680\U000000e5\U00000430\U000007ff\U00004f8b\U000007ff0x\U000000fca\U000000df\U00004e2d\U00008a9e-", "10xa--oqa2b1nd0al709gf0ma9060y2temz91ala82018o"},
		{"\U000000f8\U00000432\U000003b4\U000000ff\U00006587\U000000f8\U000003b3\U000000e7\U000000dfy\U000003b5\U00000433\U00000431\U00000800-z\U000000df\U00008a9e\U00000430\U0001f680", "y-z-4kad7b1ha6dt02bias61nkagy656nkg11b1j5e5466d"},
		{"\U00000432\U000004341\U0001f600\U000003b4a\U00000430\U000003b5\U0000672c\U0000ffff-\U0000672c\U000000e5", "1a--wla607aha47fmas9744wba88508bkliw"},
		{"1\U000003b1-\U00003048\U000000f8\U00000433999\U000000fc\U000003b6\U00004f8b", "1-999-wua5a151cqb11gx470adopd"},
		{"\U00000434\U000000f1\U000000e5\U00000100\U000003b4\U000000e9\U000000ff\U00003048\U000007ff\U000000e9\U0001f680\U000003b6\U00000800\U000000e9\U00000080\U000000e9\U000003b2\U000000f6\U000003b1\U00000080\U000003b4\U000003b4", "aa51aqaaab2d9b3ej983flavkaz47tk83awa2667smkn7f"},
		{"\U0000672c\U00000430\U000000fc\U0000672c0\U00000080\U000000f89\U000000e5\U000003b1\U000003b2\U000000e4\U000000e90\U00008a9e\U000000df\U000000e8\U00004e2d\U00000431\U00000800\U000007ff\U00000431\U0000672c\U000000df\U0000672c\U00000800", "090-ba19ba6ah4ah5nub550eoa69p3aa546osad37388a251dcarb8207u"},
		{"c\U000065e5c\U0000ffff\U00000080\U000003b1\U00004e2d\U000065e5\U00003048\U000003b4\U000000e5\U000000f8\U000000df\U00004f8b\U000000e49\U000003b3a\U000007ff\U00000433\U000000e8", "cc9a-ca48c9ag5a9m723a3ah99oty2aj80nfhoefff747jea06593f"},
		{"\U0001f6809\U0000672c\U000000ff\U000000f8\U0000ffff\U000003b5\U0000ffff\U000003b3\U00000100\U00008a9e9\U000003b5\U00000430\U000000e7a\U000000e7\U00004e2d\U00008a9e\U0000ffff\U000000e7\U00005b57", "99a-3laba8i7bk320evad31nrx59cljobkt0bs63iha33028cbal50499k"},
		{"1zz\U000000fcx\U00004e2d\U00004e2d\U00000433\U00004e2d\U000003b2\U000003b6\U0001f680\U0001f680\U000000f6\U000000df\U000003b39\U000000f6\U000000e7\U00000430\U0001f600\U0001f680\U000000ff0\U000003b2\U00003048y\U000000e8\U0000ffffyb\U00000434\U00000434\U0001f600\U00000100\U000000df\U00004f8b", "1zzx90yyb-j1af5gp4qc5gtcxa212khap7d28o2bzba67751a95mgab589h6673lesq0cla475bai"},
		{"\U00000432\U000000f6\U00000432\U00003048\U000000e4\U00000080\U0000672c\U000003b5\U000007ff\U00004e2d\U000003b3\U00004e2d", "a3rzb97nja06eb109e261hyq0cba7987e"},
		{"\U00000431\U00000432\U000000e9\U000000f6\U00000080\U000000df9\U000000e5\U00000432a\U000000e7\U00005b57\U000007ff9", "9a9-a98bgbpk1js98alag567jno8z"},
		{"\U000000e7z\U000000ff-\U000000f8\U00000800\U00000431\U00003048\U000003b3\U00004f8b\U00005b57\U000000e9\U00004e2d\U000003b6\U00006587\U0000672c\U000000fc\U000000e9\U00003048\U00005b57\U00000100\U00005b57\U000003b6\U000000f6\U000000e8\U000007ff\U000000f6\U000000f6\U000000df\U000000f8\U00000100", "z--hia3ahfa8hbaqh9bzbug058iubd76vxx7ala1928ufa5342q7ohz76fgab8439e5wk"},
		{"\U000000e7-\U000003b3\U00000100\U000000e5z\U00005b57\U000003b2\U00000433", "-z-yiag0kz3pda24hk058c"},
		{"\U000000f6\U000000e4\U0000ffff\U00003048\U000000f1\U000000dfz\U00000431\U000000df\U000007ff\U000000fc\U00004e2d\U000000e8\U00000100\U00005b57\U00008a9e\U000003b6\U00000080aaz\U00004f8b\U000000f6\U000000f8\U000003b6\U000000e5c9\U000000f1", "zaazc9-ba27eb1cs5a7il5dk8a6d3du48ega80yd28av54twg0fhpht76fowvpnmlz"},
		{"0-\U00000430\U00000431\U000003b2\U00000080\U00005b57\U000003b4\U00004e2d1a\U00000434\U000000f8\U0000ffff-\U000000e7\U000000e8\U000003b3\U000000e5\U00000432\U00000430\U000004320\U00000433\U000000e4\U0001f680\U000000e4\U000000ff", "0-1a-0-ca81fahvm9r1dv60cxak34tlai6abyn63548bnslcpc27cloh5b"},
		{"\U00004e2d\U000000e9", "9ca3760b"},
		{"\U000000f1\U000000df\U000004300a\U00000432\U00000080\U00000433\U00000432\U000003b5yy\U000000e7\U0000672c\U000000e4\U00000800\U00000433y\U00000432y\U000003b2\U000000e5\U00000432\U0000ffff\U000000e8\U000003b2\U000000e4\U0000672c\U00000433\U000000df\U000000fcb\U000000f1\U00000800", "0ayyyyb-ca66fha6ccmyt6kpa0rz02cca7c25qnbbgdpgj3920apa44709ema29214k"},
		{"\U00000800\U000003b4-\U000000e9\U0001f680\U00004f8b\U00000432\U000000f8\U000065e5", "--bga9bw9pcsaq6pdn0m7mqbgq74d"},
		{"\U00000431\U000065e5\U000000df\U000000e4\U00000432\U0001f600\U00004e2d\U000003b5\U00006587\U000003b1\U00000800\U00005b57\U000004301\U000065e5\U000003b2\U0001f600\U0000672c\U000003b2\U00000432", "1-pfap28zgaar99geamg797iw53udsmbw65a2hbla100doz03tka"},
		{"\U0000043399\U00004f8ba\U0001f600\U00000430z\U00003048c\U00003048\U000000e7a\U000003b4\U00003048\U00006587b\U000000f81b\U000000e7\U000003b2\U00000433\U00000434\U000003b49", "99azcab1b9-s6ae2t257ayag01spbpu6608ubad6713qk4seg776h"},
		{"\U00000432\U00000433\U00000100\U0001f600\U000003b2\U000000ff\U000007ff\U000000e8\U000003b1\U000003b29\U000007ff\U000004341\U000003b2\U00003048\U000000f8\U000007ff\U000000e9b", "91b-5lah3gzbh713dhadc96noaw546meae9507qimy2f"},
		{"\U00003048\U0000ffffb\U00000431\U00004f8bx\U000000f8a\U00000430\U00000433\U000003b4\U000000e49\U000003b6\U00008a9e\U00006587\U000000e8\U000000f1\U000003b1\U00008a9e9c\U00006587\U0000672c", "bxa99c-dua7a0f1cw46b5a2a81ola0b4890n5uveqkvdfa559fp74sea27223e"},
		{"\U00000434", "d1a"},
		{"a\U00000433\U0001f680\U00008a9ezx\U000003b2\U00000800\U000000ffx\U000003b3c\U000003b5\U000065e5\U000000ff\U000000e9\U0001f600\U000004301\U00000800\U000000fc\U00006587\U0000ffff\U00000080\U000000f6\U000000f8\U000000e7\U00000800\U000000f6\U0000ffff\U00008a9e\U000000df", "azxxc1-ga47efcr9lby7c0bc758iua3b07rrb514mjaf48690dw8b6093bxa82528fga88336qwlda"},
		{"\U000000e9\U000003b60\U000000f1\U00000433\U000000e8\U000000e4\U00000430\U0001f680", "0-0falc5b193asyava20295i"},
		{"\U000000e8\U000007ff\U00005b57\U00000434\U00000434\U000000e7\U00000433\U00000800-\U000000e4\U000000e9\U000000f1\U000000e5\U00004e2d\U000000e4\U000000e4\U00000080\U00000431\U000003b1\U000008009-\U00003048\U000000fc\U000003b5\U00000800\U000003b1\U00005b57\U000003b5\U000000f8\U000003b6\U000003b2\U000000ff\U00006587", "-9--ba31caagpjo0hre9b5by16fdat8cbw11ycbwa853w5ake17402aex5g399cya1979f"},
		{"\U00000432\U000000ff\U00004e2d\U000003b4\U000003b6\U000065e5\U00000430b\U000000ff\U000004311\U0001f600\U00005b57y1", "b1y1-fsab369bqa21imae3838t609aw44aph86j"},
		{"\U000003b4\U000000809\U00004e2dy\U00000433\U000003b1\U000008000a", "9y0a-a810cra33hi4w0i7p"},
		{"\U00006587\U00003048\U00005b57\U00000433\U0000ffff\U000000e4\U00000430\U00000800\U00005b57x\U00000434\U000000df\U000007ff\U000000e7\U000003b3\U000000ff\U000003b4\U000065e5\U000000f1\U0001f600\U0000672c\U000000f8x\U00000430\U00000080\U00000080\U000000fc\U000000f8z\U00003048\U000000f8", "xxz-caa18c7a0a4g4cdb3cwb967fra61sja9bxa605rsa6828uva7666yea3251ewfc8sour11jbzs9b"},
		{"0\U00000430\U0001f680\U00000433\U000000e9\U000065e5\U000000e5\U00000430\U000000f1\U0000ffff\U000000e5\U000007ff\U00008a9e\U00000800\U00000430\U000003b5\U000000f6x\U00000080", "0x-ca61baw1dzb889b98acac7a294jpa00759amqoeys1s20s6a"},
		{"\U00004e2da\U000000df\U0000672c9\U000003b1z\U00000432", "a9z-5ka527afwag131by1tb"},
		{"\U00000434\U000000df9\U0001f600x\U0000ffff\U000003b3\U0000672c", "9x-fia210alsau468bttqjyj7o"},
		{"\U0000ffff99\U00000080\U00006587\U000003b3\U00000431111\U00003048\U00000433\U000000e7\U000003b1\U000000e8\U000003b2\U000003b6\U00000800", "99111-ca83eia035dlae7b54j5a417l470nvf2h2b9v"},
		{"\U00000430\U000000f1\U00000430\U000065e5\U000065e5-\U000003b6\U000000f8y\U000007ff\U00000080\U00005b57\U00004f8b\U000000f6\U000004341\U00000431\U00008a9e\U0000672cb\U000003b6\U00000431\U00004f8b\U00000080\U000000df\U00003048y\U0001f600\U000003b3\U000065e5\U00003048\U00005b57\U000000e4\U000003b2", "-y1by-cac47enbxhocva791gma9ag87rba0ac2d363loz5sca6711rha5462fpa9449eav865hqp91an7q9g"},
		{"\U00003048\U00000433\U00000080", "a70qj56c"},
		{"\U000000e4-\U000000e90\U000065e5\U00000080\U0001f680\U0000672c\U00000434b\U00000434\U00006587\U000000f8\U000000f6\U0000ffff\U000000fcb", "-0bb-ca11deb9gra5bz90eba90053aqcbg6j8n19e1zh2a"},
		{"\U00008a9e\U00004f8b\U00000100\U000000f8\U0001f680\U000000fc\U000000e9\U000000e8\U00003048\U000000e5\U000065e5\U0001f680\U0001f680\U00000431\U00005b57\U00000431\U00000080\U000004319c", "9c-a71boaf8h6a8a945eab0487lbqzds8qbfk9a7p5j4182dgaa"},
		{"\U000007ff", "3tb"},
		{"\U00000080\U00006587\U000000f1\U0000ffff\U000004329\U00000080\U000000e8\U000065e5\U00000800\U000000f61\U0000ffff\U00000430\U00000800\U000000e8\U000000e4\U00000431az\U00000431\U00000431\U00000100\U0001f6809\U0001f680\U0000672c\U0001f6809\U000003b5\U00006587\U000000e8\U0000672c\U00005b57\U000007ff\U00000080\U00006587", "91az99-abf90hhbbf9i8cvi748bb8bvacaj115tiad63856ciq1bvae21zbupea84120kia99791tbab"},
		{"\U0001f600\U000000f1\U000000df", "zca9aw995y"},
		{"\U000000e5\U000000e7\U0001f600", "5cae75959a"},
		{"\U00003048\U000000df\U000000df\U00000430\U00000800\U00000432\U000000ff\U000004319\U000000df\U000000f8\U00004f8b\U0000ffff\U0000ffff\U00000434\U00000431\U0001f680\U000003b4\U000000e8\U00000431\U00004e2d\U0001f600\U000065e5\U000000e4zx9a\U000065e5\U0000672c\U00006587\U000003b1\U00000431\U00000800\U00000431\U000003b4\U000000f1b", "9zx9ab-9saab4c3b9gsdtet13cgbh33tuadcgah9c969nsa7289zrgtg3tie31p1pcfa232iv426ka96214u37da"},
		{"\U00000080", "a"},
		{"\U0000042d\U00000188\U000004af\U00000141\U000004d2\U0000013a\U000002ee", "lfan6s84cq5blwaph"}, // adapt sees delta = 455, the loop bound
	}
	for _, c := range cases {
		if got := punycode([]rune(c.in)); got != c.want {
			t.Errorf("punycode(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestHostLongURL(t *testing.T) {
	// The host is valid; only the URL length refuses it.
	if _, ok := Host("https://example.org/" + strings.Repeat("p", MaxURL)); ok {
		t.Fatal("URL above MaxURL accepted")
	}
}

func TestCanonicalExactLimit(t *testing.T) {
	red := icon(t, color.NRGBA{R: 255, A: 255})
	pad := MaxPNG - len(red) - 12 - len("Comment\x00")
	b := insertChunk(red, "tEXt", append([]byte("Comment\x00"), bytes.Repeat([]byte("x"), pad)...))
	if len(b) != MaxPNG {
		t.Fatal(len(b))
	}
	if got, err := Canonical(b); err != nil || !bytes.Equal(got, red) {
		t.Fatal(err)
	}
}

func TestRequestGuards(t *testing.T) {
	r := request{V: 1, Hosts: []string{"a.example.org"}}
	short, ok := padTo(func(pad []byte) []byte { r.Pad = pad; return mustMarshal(r) }, 1000)
	if !ok {
		t.Fatal("unreachable")
	}
	_, err := DecodeRequest(short)
	mustErr(t, "valid but short", err, ErrRequest)
	// An unknown key that sorts after every known one: the decoder fills the struct before it fails.
	last := padded(t, map[string]any{"v": 1, "hosts": []string{"a.example.org"}, "pad": []byte{}, "zzzzzz": 1})
	_, err = DecodeRequest(last)
	mustErr(t, "unknown last key", err, ErrRequest)
	nonzero, _ := padTo(func(pad []byte) []byte {
		if len(pad) > 0 {
			pad[len(pad)-1] = 1
		}
		r.Pad = pad
		return mustMarshal(r)
	}, RequestSize)
	_, err = DecodeRequest(nonzero)
	mustErr(t, "padding not zero", err, ErrRequest)
}

func TestResponseGuards(t *testing.T) {
	asked := []string{"a.example.org"}
	red := icon(t, color.NRGBA{R: 255, A: 255})
	encTo := func(m map[string]any, target int) []byte {
		b, ok := padTo(func(pad []byte) []byte { m["pad"] = pad; return mustMarshal(m) }, target)
		if !ok {
			t.Fatal("unreachable", target)
		}
		return b
	}
	valid := func() map[string]any {
		return map[string]any{"v": 1, "icons": []Icon{{Host: "a.example.org", PNG: red}}}
	}
	if got, err := DecodeResponse(encTo(valid(), MaxResponse), asked); err != nil || len(got) != 1 {
		t.Fatal("exactly MaxResponse refused", err)
	}
	_, err := DecodeResponse(encTo(valid(), ResponseBlock+1000), asked)
	mustErr(t, "not a multiple", err, ErrResponse)
	m := valid()
	m["zzzzzz"] = 1
	_, err = DecodeResponse(encTo(m, ResponseBlock), asked)
	mustErr(t, "unknown last key", err, ErrResponse)
	_, err = DecodeResponse(encTo(map[string]any{"v": 1, "icons": nil}, ResponseBlock), asked)
	mustErr(t, "null icons", err, ErrResponse)
	// Oversized input is refused before the decoder allocates.
	big := make([]byte, MaxResponse+ResponseBlock)
	if n := testing.AllocsPerRun(1, func() { _, _ = DecodeResponse(big, asked) }); n != 0 {
		t.Fatalf("%v allocations for an oversized response", n)
	}
	if n := testing.AllocsPerRun(1, func() { _, _ = DecodeResponse(big[:MaxResponse], asked) }); n == 0 {
		t.Fatal("a response of MaxResponse bytes does not reach the decoder")
	}
	// An unpadded encoding of exactly one block needs no further block.
	enc := func(n int) []byte {
		return mustMarshal(response{V: 1, Icons: []Icon{{Host: "a.example.org", PNG: make([]byte, n)}}, Pad: []byte{}})
	}
	n := 0
	for len(enc(n)) != ResponseBlock {
		n++
	}
	if b := EncodeResponse([]Icon{{Host: "a.example.org", PNG: make([]byte, n)}}); len(b) != ResponseBlock {
		t.Fatal(len(b))
	}
	if headerLen(70000) != 5 {
		t.Fatal("headerLen")
	}
}

func TestCacheGuards(t *testing.T) {
	holder := items.ID{4}
	key := testKey(5)
	svc := "https://icons.example.org"
	red := icon(t, color.NRGBA{R: 255, A: 255})
	full := iconsDoc{V: 1, Service: svc, Entries: []entry{{"a.example.org", red, 1}}}
	discarded := func(name string, stored []byte) {
		t.Helper()
		if c := mustOpen(t, key, holder, stored); c.Service() != "" || len(c.entries) != 0 {
			t.Fatal(name)
		}
	}
	// A correctly sealed content under a file version other than 1.
	f := sealDoc(t, key, holder, full)
	var sf sealedIcons
	if err := cbor.Unmarshal(f, &sf); err != nil {
		t.Fatal(err)
	}
	sf.V = 2
	discarded("file version", mustMarshal(sf))
	discarded("doc version", sealDoc(t, key, holder, iconsDoc{V: 2, Service: svc, Entries: full.Entries}))
	discarded("unknown last key", sealDoc(t, key, holder, map[string]any{"v": 1, "service": svc,
		"entries": full.Entries, "zzzzzzzz": 1}))
	discarded("duplicate", sealDoc(t, key, holder, iconsDoc{V: 1, Service: svc,
		Entries: []entry{{"a.example.org", red, 1}, {"a.example.org", red, 1}}}))
	discarded("origin not normalised", sealDoc(t, key, holder, iconsDoc{V: 1, Service: svc + ":443",
		Entries: full.Entries}))
	// Size limit before decoding (allocation test), and a file of exactly the limit reaches the decoder.
	big := make([]byte, MaxCacheFile+1)
	if n := testing.AllocsPerRun(1, func() { openIcons(key, holder, big) }); n != 0 {
		t.Fatalf("%v allocations for an oversized file", n)
	}
	if n := testing.AllocsPerRun(1, func() { openIcons(key, holder, big[:MaxCacheFile]) }); n == 0 {
		t.Fatal("a file of MaxCacheFile bytes does not reach the decoder")
	}
	// Seal sorts: many entries reopen.
	c := mustOpen(t, key, holder, nil)
	if err := c.SetService(svc); err != nil {
		t.Fatal(err)
	}
	keep := map[string]bool{}
	for _, h := range hostsN(40) {
		c.Put(h, red, 1)
		keep[h] = true
	}
	if c2 := mustOpen(t, key, holder, c.Seal(keep)); len(c2.entries) != 40 {
		t.Fatal("unsorted seal")
	}
	// Off returns no error; switching to a smaller origin empties the cache.
	if err := c.SetService("https://a.example.org"); err != nil || len(c.entries) != 0 {
		t.Fatal("other origin keeps icons", err)
	}
	if err := c.SetService(""); err != nil {
		t.Fatal(err)
	}
}

func TestParseOriginGuards(t *testing.T) {
	exact := "https://" + strings.Repeat("a", MaxOrigin-len("https://"))
	if o, err := ParseOrigin(exact); err != nil || o != exact {
		t.Fatal("MaxOrigin refused", err)
	}
	for _, in := range []string{"wss://icons.example.org", "https://:8443"} {
		if _, err := ParseOrigin(in); !errors.Is(err, ErrOrigin) {
			t.Errorf("ParseOrigin(%q) = %v", in, err)
		}
	}
}

func TestIsPNG(t *testing.T) {
	if !IsPNG(pngSignature) || IsPNG(pngSignature[:7]) || IsPNG([]byte("<svg")) {
		t.Fatal("IsPNG")
	}
}

func TestCacheOuterUnknownKey(t *testing.T) {
	holder := items.ID{6}
	key := testKey(6)
	red := icon(t, color.NRGBA{R: 255, A: 255})
	f := sealDoc(t, key, holder, iconsDoc{V: 1, Service: "https://icons.example.org",
		Entries: []entry{{"a.example.org", red, 1}}})
	var sf sealedIcons
	if err := cbor.Unmarshal(f, &sf); err != nil {
		t.Fatal(err)
	}
	stored := mustMarshal(map[string]any{"v": sf.V, "sealed": sf.Sealed, "zzzzzzzz": 1})
	if c := mustOpen(t, key, holder, stored); c.Service() != "" || len(c.entries) != 0 {
		t.Fatal("file with an unknown key opened")
	}
}
