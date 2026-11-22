package a

func f(a, b, c bool, n int) int {
	if a { // single condition: ok
		return 1
	}
	if a && b { // want `if condition contains &&`
		return 2
	}
	if a || (b && c) { // want `if condition contains \|\|`
		return 3
	}
	if !(a || b) { // want `if condition contains \|\|`
		return 4
	}
	if x := a && b; x { // the init statement is not the decision
		return 5
	}
	for i := 0; i < n; i++ { // ok
	}
	for i := 0; i < n && a; i++ { // want `for condition contains &&`
	}
	for a || b { // want `for condition contains \|\|`
		break
	}
	for {
		break
	}
	switch {
	case a: // ok
	case b && c: // want `case condition contains &&`
	case n > 1, a || c: // want `case condition contains \|\|`
	}
	switch a || b { // want `switch condition contains \|\|`
	case true:
	}
	switch n {
	case 1, 2:
	default:
	}
	if func() bool { return a && b }() { // function literals are skipped
		return 6
	}
	v := a && b // not a decision
	_ = v
	return 0
}

func g(x any) {
	switch x.(type) { // type switches have no conditions
	case int:
	}
}
