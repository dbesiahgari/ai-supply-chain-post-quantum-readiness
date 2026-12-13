package main
import ("crypto/tls"; "fmt"; "os")
func main() {
  conn, err := tls.Dial("tcp", os.Args[1], &tls.Config{InsecureSkipVerify: true})
  if err != nil { fmt.Println("FAIL", err); return }
  state := conn.ConnectionState()
  fmt.Printf("OK version=%x\n", state.Version)
  conn.Close()
}
