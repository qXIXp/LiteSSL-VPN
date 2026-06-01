all: 
	g++ -std=c++11 -o vpnserver vpnserver.cpp -lssl -lcrypto  -lcrypt -lpthread
	g++ -std=c++11 -o vpnclient vpnclient.cpp -lssl -lcrypto

	sudo docker cp ./vpnclient HostU:/vpnclient
	sudo docker cp ./cert/client.crt HostU:/cert/client.crt
	sudo docker cp ./cert/client.key HostU:/cert/client.key
	sudo docker cp ./cert/ca.crt HostU:/cert/ca.crt

	sudo docker cp ./vpnclient HostX:/vpnclient
	sudo docker cp ./cert/client.crt HostX:/cert/client.crt
	sudo docker cp ./cert/client.key HostX:/cert/client.key
	sudo docker cp ./cert/ca.crt HostX:/cert/ca.crt

clean: 
	rm -f vpnserver vpnclient
