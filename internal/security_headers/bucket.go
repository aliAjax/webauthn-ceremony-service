package security_headers

import "time"

func initialTokens(now time.Time, burst float64) bucket {
	return bucket{tokens: 0, last: now}
}
