#include <cstdint>
#include <cstring>
#include <cstdio>
#include <cmath>

struct Vec3 { float x, y, z; };
struct Quat { float x, y, z, w; };

struct Entity {
    virtual ~Entity() = default;
    virtual float tick(float dt) = 0;
    virtual int kind() const = 0;
    uint64_t id;          // 0x08
    Vec3 pos;             // 0x10
    Quat rot;             // 0x1C
    float health;         // 0x2C
    float max_health;     // 0x30
    int32_t team;         // 0x34
    bool alive;           // 0x38
    uint8_t flags;        // 0x39
    uint16_t zone;        // 0x3A
    char name[24];        // 0x3C
    Entity* target;       // 0x58 (after padding)
};

struct Vehicle : Entity {
    float speed;          // 0x60
    float fuel;           // 0x64
    int32_t passengers;   // 0x68
    int32_t gear;          // 0x6C
    float wheel_angles[4];// 0x70
    Vec3 velocity;        // 0x80
    double odometer;      // 0x90 (padding)
    const char* model;    // 0x98
    float tick(float dt) override;
    int kind() const override { return 2; }
};

struct Ped : Entity {
    float stamina;
    float armor;
    int32_t weapon_id;
    int32_t ammo;
    Entity* vehicle;
    Vec3 aim;
    float tick(float dt) override;
    int kind() const override { return 1; }
};

struct Node { Node* next; Node* prev; Entity* entity; float dist; int32_t bucket; };
struct World {
    Node* head; Node* tail; int32_t count; int32_t capacity;
    float time_scale; double elapsed; Entity** entities; int32_t entity_count;
    char region[32];
};

__attribute__((noinline)) float Vehicle::tick(float dt) {
    speed += dt * 3.5f; if (speed > 55.0f) speed = 55.0f;
    fuel -= dt * speed * 0.001f; if (fuel < 0) { fuel = 0; alive = false; }
    pos.x += velocity.x * dt; pos.y += velocity.y * dt; pos.z += velocity.z * dt;
    odometer += (double)speed * dt;
    for (int i=0;i<4;i++) wheel_angles[i] += speed * dt * 0.3f;
    gear = speed < 5 ? 1 : speed < 15 ? 2 : speed < 30 ? 3 : 4;
    return speed + fuel + (float)odometer;
}
__attribute__((noinline)) float Ped::tick(float dt) {
    stamina -= dt * 2.0f; if (stamina < 0) stamina = 0;
    health += dt * 0.5f; if (health > max_health) health = max_health;
    if (target) { aim.x = target->pos.x - pos.x; aim.y = target->pos.y - pos.y; aim.z = target->pos.z - pos.z; }
    if (ammo > 0 && weapon_id >= 0) ammo--;
    return stamina + armor + aim.x + aim.y;
}
__attribute__((noinline)) void damage(Entity* e, float amt, Entity* src) {
    e->health -= amt; e->target = src;
    if (e->health <= 0) { e->alive = false; e->flags |= 0x80; }
    e->zone = (uint16_t)(e->pos.x / 100.0f);
}
__attribute__((noinline)) float distance2(const Entity* a, const Entity* b) {
    float dx=a->pos.x-b->pos.x, dy=a->pos.y-b->pos.y, dz=a->pos.z-b->pos.z;
    return dx*dx+dy*dy+dz*dz;
}
__attribute__((noinline)) void insert(World* w, Node* n) {
    n->next=nullptr; n->prev=w->tail;
    if (w->tail) w->tail->next=n; else w->head=n;
    w->tail=n; w->count++;
    n->bucket = (int32_t)(n->entity->pos.x) % 64;
    n->dist = std::sqrt(distance2(n->entity, w->head->entity));
}
__attribute__((noinline)) double simulate(World* w, float dt) {
    double total=0; w->elapsed += dt * w->time_scale;
    for (Node* n=w->head;n;n=n->next) {
        Entity* e=n->entity;
        if (e->alive) total += e->tick(dt) + e->kind() + e->team + e->id % 7;
        if (n->next) damage(e, n->dist * 0.001f, n->next->entity);
    }
    for (int i=0;i<w->entity_count;i++) total += w->entities[i]->health + w->entities[i]->rot.w;
    return total + w->elapsed;
}
__attribute__((noinline)) void describe(World* w, Vehicle* v, Ped* p) {
    std::printf("%s %s %s %d %d %f %f %lld %d %d\n", w->region, v->name, v->model,
        w->count, w->capacity, v->fuel, p->armor, (long long)v->id, p->weapon_id, v->passengers);
    std::strncpy(v->name, "copcar", sizeof(v->name));
    std::strncpy(w->region, "leonida", sizeof(w->region));
    p->vehicle = v; v->rot = {0,0,0,1}; p->rot.x = 0.5f;
}
int main(int argc,char**argv){
    Vehicle v{}; Ped p{}; World w{}; Node a{}, b{};
    v.id=42; v.health=100; v.max_health=100; v.alive=true; v.fuel=50; v.model="vapid";
    p.id=7; p.health=80; p.max_health=100; p.alive=true; p.stamina=90; p.ammo=30; p.weapon_id=3;
    w.capacity=128; w.time_scale=1.0f; Entity* es[2]={&v,&p}; w.entities=es; w.entity_count=2;
    a.entity=&v; b.entity=&p; insert(&w,&a); insert(&w,&b);
    describe(&w,&v,&p);
    double t=0; for(int i=0;i<argc+10;i++) t+=simulate(&w,0.016f);
    std::printf("%f %s\n", t, argv[0]); return (int)t & 1;
}
