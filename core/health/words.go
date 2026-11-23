package health

// words are the built-in password words of the strength estimate (HE-9), most notorious first: the rank of a word
// is its position (1-based). The list was written for this project from common knowledge about frequent passwords
// in English and German (no third-party list); every entry is lower-case ASCII letters or digits of 3 to 16
// characters, without duplicates (checked by TestWords). It is deliberately small: dictionary passwords outside it
// are caught by the breach check (HE-12).
var words = []string{
	"password", "123456", "123456789", "12345678", "12345", "qwerty", "1234567", "111111", "1234567890", "123123",
	"abc123", "passwort", "qwertz", "hallo", "iloveyou", "000000", "letmein", "welcome", "admin", "monkey",
	"dragon", "football", "baseball", "sunshine", "princess", "master", "shadow", "superman", "michael", "charlie",
	"secret", "geheim", "login", "hello", "freedom", "whatever", "trustno1", "starwars", "computer", "internet",
	"schatz", "sommer", "summer", "winter", "spring", "autumn", "love", "liebe", "test", "guest",
	"root", "changeme", "default", "access", "pass", "soccer", "hockey", "batman", "mustang", "jordan",
	"harley", "ranger", "buster", "tigger", "pepper", "ginger", "cookie", "flower", "hunter", "maggie",
	"cheese", "chocolate", "banana", "orange", "purple", "matrix", "pokemon", "minecraft", "fussball", "bayern",
	"schalke", "borussia", "deutschland", "berlin", "hamburg", "muenchen", "mama", "papa", "family", "familie",
	"654321", "666666", "121212", "987654321", "112233", "159753", "147258369", "1q2w3e4r", "1qaz2wsx", "zaq12wsx",
	"asdfgh", "asdf", "abcdef", "abcd", "abc", "sonne", "blume", "katze", "hund", "stern",
	"engel", "schule", "arbeit", "urlaub", "killer", "jessica", "daniel", "thomas", "andreas", "michelle",
}

// wordRank maps each word to its rank (1-based).
var wordRank = rankOf(words)

func rankOf(list []string) map[string]int {
	m := make(map[string]int, len(list))
	for i, w := range list {
		m[w] = i + 1
	}
	return m
}
