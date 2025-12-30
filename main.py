from Application.orchestration import SnifferApplication

if __name__ == "__main__":
    app = SnifferApplication()
    
    print("Simple Packet Tracer (DDD Version)")
    print("Supported protocols: TCP, UDP, ICMP, DNS")
    
    while True:
        user_input = input("\nEnter protocol to analyze (or 'Q' to quit): ").upper()
        
        if user_input == 'Q':
            app.shutdown()
            break
            
        if user_input in ["TCP", "UDP", "ICMP", "DNS"]:
            app.run_session(user_input)
        else:
            print("Unsupported protocol. Choose from: TCP, UDP, ICMP, DNS")