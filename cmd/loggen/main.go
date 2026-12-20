// Command loggen writes realistic demo logs, including attacks, for trying SentinelLite.
//
//	loggen -dir ./demo-logs -attacks
package main

import (
	"flag"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"time"
)

func main() {
	dir := flag.String("dir", "demo-logs", "where to write auth.log, access.log and app.log")
	attacks := flag.Bool("attacks", true, "include brute force, spraying and probes")
	every := flag.Duration("every", 200*time.Millisecond, "time between normal lines")
	flag.Parse()
	if err := os.MkdirAll(*dir, 0o755); err != nil {
		panic(err)
	}
	open := func(name string) *os.File {
		f, err := os.OpenFile(filepath.Join(*dir, name), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
		if err != nil {
			panic(err)
		}
		return f
	}
	auth, access, app := open("auth.log"), open("access.log"), open("app.log")
	hosts := []string{"web-01", "web-02", "db-01"}
	paths := []string{"/", "/products", "/cart", "/checkout", "/api/orders", "/static/app.js"}
	clients := []string{"197.232.61.12", "41.90.64.7", "105.161.20.33", "102.68.77.200"}
	attackers := []string{"203.0.113.45", "198.51.100.23", "45.155.205.99"}
	users := []string{"admin", "root", "oracle", "ubuntu", "test", "postgres", "git", "deploy"}

	start := time.Now()
	for i := 0; ; i++ {
		now := time.Now()
		host := hosts[rand.IntN(len(hosts))]
		ip := clients[rand.IntN(len(clients))]
		status := []int{200, 200, 200, 200, 304, 302, 404}[rand.IntN(7)]
		fmt.Fprintf(access, "%s - - [%s] \"GET %s HTTP/1.1\" %d %d \"-\" \"Mozilla/5.0\"\n",
			ip, now.Format("02/Jan/2006:15:04:05 -0700"), paths[rand.IntN(len(paths))], status, 500+rand.IntN(5000))
		fmt.Fprintf(app, `{"time":%q,"level":"info","app":"duka-api","host":%q,"msg":"order created","order_id":"ORD-%d","phone":"0712%06d"}`+"\n",
			now.Format(time.RFC3339Nano), host, 10000+i, rand.IntN(1000000))
		if i%10 == 0 {
			fmt.Fprintf(auth, "%s %s sshd[%d]: Accepted publickey for deploy from 10.0.4.%d port %d ssh2: ED25519 SHA256:abc\n",
				now.Format(time.Stamp), host, 1000+i, rand.IntN(250), 40000+rand.IntN(20000))
		}
		if *attacks && time.Since(start) > 3*time.Second && i%25 == 0 {
			attacker := attackers[rand.IntN(len(attackers))]
			for j := 0; j < 12; j++ {
				fmt.Fprintf(auth, "%s %s sshd[%d]: Failed password for invalid user %s from %s port %d ssh2\n",
					now.Format(time.Stamp), host, 2000+j, users[j%len(users)], attacker, 50000+j)
			}
			fmt.Fprintf(access, "%s - - [%s] \"GET /.env HTTP/1.1\" 404 153 \"-\" \"curl/8.5\"\n", attacker, now.Format("02/Jan/2006:15:04:05 -0700"))
			for j := 0; j < 25; j++ {
				fmt.Fprintf(app, `{"time":%q,"level":"error","app":"duka-api","host":%q,"msg":"callback rejected","event":"mpesa_callback","result_code":"1032","password":"hunter2"}`+"\n",
					now.Format(time.RFC3339Nano), host)
			}
		}
		time.Sleep(*every)
	}
}
