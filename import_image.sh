make clean
make 
make image
docker save -o yamong.tar yamong:latest
microk8s ctr images import yamong.tar