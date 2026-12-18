#include <cstdio>
#include <cstddef>
#define main real_main
#include "benign.cpp"
#undef main
int main(){printf("Entity size=%zu id=%zu pos=%zu rot=%zu health=%zu max=%zu team=%zu alive=%zu flags=%zu zone=%zu name=%zu target=%zu\n",sizeof(Entity),offsetof(Entity,id),offsetof(Entity,pos),offsetof(Entity,rot),offsetof(Entity,health),offsetof(Entity,max_health),offsetof(Entity,team),offsetof(Entity,alive),offsetof(Entity,flags),offsetof(Entity,zone),offsetof(Entity,name),offsetof(Entity,target));
printf("Vehicle size=%zu speed=%zu fuel=%zu pass=%zu gear=%zu wheels=%zu vel=%zu odo=%zu model=%zu\n",sizeof(Vehicle),offsetof(Vehicle,speed),offsetof(Vehicle,fuel),offsetof(Vehicle,passengers),offsetof(Vehicle,gear),offsetof(Vehicle,wheel_angles),offsetof(Vehicle,velocity),offsetof(Vehicle,odometer),offsetof(Vehicle,model));
printf("Ped size=%zu stamina=%zu armor=%zu weapon=%zu ammo=%zu vehicle=%zu aim=%zu\n",sizeof(Ped),offsetof(Ped,stamina),offsetof(Ped,armor),offsetof(Ped,weapon_id),offsetof(Ped,ammo),offsetof(Ped,vehicle),offsetof(Ped,aim));
printf("Node size=%zu next=%zu prev=%zu entity=%zu dist=%zu bucket=%zu\n",sizeof(Node),offsetof(Node,next),offsetof(Node,prev),offsetof(Node,entity),offsetof(Node,dist),offsetof(Node,bucket));
printf("World size=%zu head=%zu tail=%zu count=%zu cap=%zu scale=%zu elapsed=%zu entities=%zu ecount=%zu region=%zu\n",sizeof(World),offsetof(World,head),offsetof(World,tail),offsetof(World,count),offsetof(World,capacity),offsetof(World,time_scale),offsetof(World,elapsed),offsetof(World,entities),offsetof(World,entity_count),offsetof(World,region));}
