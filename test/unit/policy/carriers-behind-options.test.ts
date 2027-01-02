import { describe, it, expect } from 'vitest';
import { classifyCommand, findForbiddenMatch } from '../../../src/policy/classifier.js';
import { PolicyEngine } from '../../../src/policy/engine.js';
import type { Profile } from '../../../src/types.js';
import { makeProfile } from '../../fixtures/profile.js';
import { cpuMs, growthRatio } from './cpu-cost.js';
import { encodedCommand as encode } from './encoded-command.js';

/**
 * GHSA-c6jf-wvpc-9rj9, GHSA-cq94-8m24-g3v3 and GHSA-f9c2-rh6x-3cgc: a command handed to
 * another program by a wrapper no table listed, by sed's `e`, or by an option spelling
 * PowerShell, docker, systemd-run and nsenter accept and this classifier did not. Most
 * dangerous rows were `safe` on 2.35.0, which an operator may run on `prod` with no prompt.
 *
 * `true` in the third column is a never-allowed match. A wrapper known by name is read
 * for certain, so what it runs keeps its own class and reaches that list. What stands
 * behind a word nobody listed is a guess: `destructive` at most, and never that list. The
 * exception is a shell given a program (`x sh -c CMD`, `x cmd /c CMD`), certain anywhere.
 */
type Row = [command: string, expected: string, forbidden?: boolean];

const engine = new PolicyEngine();
const profile = (role: Profile['role'], group: string): Profile => makeProfile({ role, group, approvalPolicy: 'ask-destructive' });

function check(rows: Row[]): void {
  it.each(rows)('%j is %s', (command, expected, forbidden = false) => {
    expect(classifyCommand(command).class).toBe(expected);
    expect(findForbiddenMatch(command) !== null).toBe(forbidden);
    // What the class is for: an operator is refused on prod, an admin asked on dev.
    const gated = expected === 'destructive' || expected === 'privileged';
    expect(engine.evaluate(command, profile('operator', 'prod')).decision).toBe(gated ? 'deny' : 'allow');
    expect(engine.evaluate(command, profile('admin', 'dev')).decision).toBe(forbidden ? 'deny' : gated ? 'require-approval' : 'allow');
  });
}

/** `safe` or `read-only`: no prompt under the default policy. */
function checkUngated(commands: string[]): void {
  it.each(commands)('%j needs no approval', (command) => {
    expect(['safe', 'read-only']).toContain(classifyCommand(command).class);
    expect(findForbiddenMatch(command)).toBeNull();
  });
}

describe('wrappers known by name', () => {
  check([
    ['prlimit sudo id -u', 'privileged'],
    ['prlimit -- sudo id', 'privileged'],
    ['prlimit --nofile=512 -n512 sudo id', 'privileged'],
    ['prlimit --pid 1 --output X sudo id', 'privileged'],
    ['prlimit rm -rf /srv/data/victim', 'destructive'],
    ['prlimit -- /usr/sbin/mkfs.ext4 -q -F /srv/data/disk.img', 'destructive', true],
    ['prlimit shutdown -h now', 'destructive', true],
    ['unshare sudo id', 'privileged'],
    ['unshare -r --mount-proc -R /mnt sudo id', 'privileged'],
    ['unshare --map-user 5 reboot', 'destructive', true],
    ['/usr/sbin/logsave /dev/null sudo id -u', 'privileged'],
    ['logsave -as /dev/null reboot', 'destructive', true],
    ['/usr/sbin/logsave /dev/null cp /tmp/a.pub /home/deploy/.ssh/authorized_keys', 'destructive', true],
    ['ssh-agent sudo id -u', 'privileged'],
    ['ssh-agent -t 5 -a /tmp/s sudo id', 'privileged'],
    ['ssh-agent rm -rf /srv/data/victim', 'destructive'],
    ['screen -dm sudo id', 'privileged'],
    ['screen -dmS name reboot', 'destructive', true],
    ['setarch x86_64 -R sudo id', 'privileged'],
    ['setarch sudo id', 'privileged'],
    ['setarch aarch64 sudo id', 'privileged'],
    ['linux64 reboot', 'destructive', true],
    ['linux32 sudo id', 'privileged'],
    ['choom -n 0 -- sudo id', 'privileged'],
    ['uclampset -m 0 -M 10 sudo id', 'privileged'],
    ['runcon system_u:system_r:x_t:s0 sudo id', 'privileged'],
    ['runcon -t x_t reboot', 'destructive', true],
    ["faketime '2020-01-01' sudo id", 'privileged'],
    ['systemd-run --unit x reboot', 'destructive', true],
    ['systemd-run rm -rf /srv/x', 'destructive'],
    ['systemd-inhibit --what idle sudo id', 'privileged'],
    ['systemd-cat -t x reboot', 'destructive', true],
    ['nsenter -m reboot', 'destructive', true],
    ['env prlimit nice sudo id', 'privileged'],
    // The program is an option's value, and its arguments stand behind `--`.
    ['/usr/sbin/start-stop-daemon --start --exec /usr/bin/sudo -- id -u', 'privileged'],
    ['start-stop-daemon -Sx /sbin/reboot', 'destructive', true],
    ['start-stop-daemon -S --startas=/bin/rm --name x -- -rf /srv/x', 'destructive'],
    ["start-stop-daemon --start --exe /bin/sh -- -c 'reboot; id'", 'destructive', true],
    ['start-stop-daemon -b -S -a /usr/bin/sudo -p /run/x -- id', 'privileged'],
    // The program gets the quoted operand as one word.
    ["start-stop-daemon --start --exec /bin/echo -- \"a'; reboot; 'b\"", 'safe'],
    ['script -qc reboot /dev/null', 'destructive', true],
    ["script -q --comm 'sudo id' /dev/null", 'privileged'],
    ['script --command=reboot', 'destructive', true],
    // BSD's script takes the command as operands, its options included.
    ['script -q /dev/null sudo id', 'privileged'],
    ['script -q /dev/null rm -rf /', 'destructive', true],
    ['script -q /dev/null rm -rf /srv/x', 'destructive'],
    ['script -q /dev/null find / -delete', 'destructive'],
    ['script -aq /tmp/o -- reboot', 'destructive', true],
    // `-t` takes the next word there, and an attached one on Linux.
    ['script -t 0 /dev/null rm -rf /', 'destructive', true],
    ['script -q -t 0 /dev/null sudo id', 'privileged'],
    ['script -t0 /dev/null reboot', 'destructive', true],
    ['script -t /dev/null reboot', 'destructive', true],
    // A long option takes the next word too, before the file or behind it.
    ['script --log-timing t out.log -- reboot', 'destructive', true],
    ['script --echo always out -- sudo id', 'privileged'],
    ['script out.log --log-timing t -- sudo id', 'privileged'],
    ['script --log-out f -- reboot', 'destructive', true],
    ['script -q -- /dev/null reboot', 'destructive', true],
    // An option of systemd-run hands over a command as well.
    ["systemd-run -p 'ExecStartPre=/usr/bin/sudo id' true", 'privileged'],
    ["systemd-run --property='ExecStartPre=/usr/bin/sudo id' true", 'privileged'],
    ["systemd-run --prop 'ExecStartPost=-/usr/bin/sudo id' echo hi", 'privileged'],
    ["systemd-run -qp 'ExecStopPost=/bin/rm -rf /' true", 'destructive', true],
    ["systemd-run -p 'ExecStopPost=-:+@!!reboot' cat /etc/hostname", 'destructive', true],
    ["systemd-run --timer-property 'ExecStartPre=reboot' ls", 'destructive', true],
    ["systemd-run -p ExecCondition=reboot ls", 'destructive', true],
    // What a wrapper's options hold is read whatever command follows.
    ["screen -s 'sudo id' ls", 'privileged'],
    ["prlimit --output 'sudo id' ls", 'privileged'],
    ["systemd-run -E 'A=sudo id' ls", 'privileged'],
    ["nsenter 'A=sudo id' ls", 'privileged'],
    ['systemd-run --property=ExecStartPre=reboot ls', 'destructive', true],
    ['systemd-run -pExecStartPre=reboot ls', 'destructive', true],
    ["systemd-run '-pExecStartPre=-sudo id' ls", 'privileged'],
    ...['ExecCondition', 'ExecStart', 'ExecStartPost', 'ExecReload', 'ExecStop', 'ExecStopPost', 'ExecStartPreEx']
      .map((name): Row => [`systemd-run -p ${name}=reboot ls`, 'destructive', true]),
    // Behind an `@` the second word is only a name.
    ["systemd-run -p 'ExecStartPre=@/bin/sh foo -c reboot' true", 'destructive', true],
    [`systemd-run -p 'ExecStartPre=-@/bin/sh "a b" -c reboot' true`, 'destructive', true],
    // A variable whose value a program runs is no data, whatever stands before it.
    ["prlimit env PAGER='sudo id' journalctl", 'privileged'],
    ["systemd-run -t env SYSTEMD_PAGER='sudo id' journalctl", 'privileged'],
    ["nsenter --net=x env SYSTEMD_PAGER='rm -rf /srv' journalctl", 'destructive'],
    ["env PAGER='sudo id' journalctl", 'privileged'],
    ["SYSTEMD_PAGER='sudo id' journalctl", 'privileged'],
    ...['|', '||', '|-', '||-'].map((pipe): Row => [`LESSOPEN='${pipe}sudo id %s' less f`, 'privileged']),
    ["A=1 PAGER='sudo id' prlimit ls", 'privileged'],
    ...['GIT_SSH_COMMAND', 'GIT_EDITOR', 'GIT_SEQUENCE_EDITOR', 'GIT_PAGER', 'GIT_EXTERNAL_DIFF', 'GIT_ASKPASS', 'GIT_PROXY_COMMAND',
      'SSH_ASKPASS', 'SUDO_ASKPASS', 'SUDO_EDITOR', 'SYSTEMD_EDITOR', 'EDITOR', 'VISUAL', 'SYSTEMD_PAGER', 'MANPAGER', 'PAGER',
      'BROWSER', 'LESSOPEN', 'LESSCLOSE', 'RSYNC_RSH'].map((name): Row => [`env ${name}='sudo id' ls`, 'privileged']),
    // An option no table has may take a value or not.
    ['prlimit -Z val reboot', 'destructive', true],
    ['prlimit -Z reboot', 'destructive', true],
    // The architecture and the context stand before the options or not at all.
    ['setarch -R reboot', 'destructive', true],
    ['setarch x86_64 -R reboot', 'destructive', true],
    ['runcon -c sudo id', 'privileged'],
    // `-t` ends in nsenter's `-m`: its value is a file, and `sudo` is the command.
    ['nsenter -mt sudo id', 'privileged'],
  ]);

  // One row for every option of the wrappers this fix added: a switch taken for an option
  // with a value hides the command. They pin what the table says today and are no second
  // source for it: an option filed wrongly in both places would pass.
  const SWITCHES: Record<string, string> = {
    prlimit: '--noheadings --raw --verbose -c -d -e -f -i -l -m -n -q -r -s -t -u -v -x -y',
    unshare: '-m --mount -u --uts -i --ipc -n --net -p --pid -U --user -C --cgroup -T --time -f --fork -r --map-root-user'
      + ' -c --map-current-user --map-auto --mount-proc --mount-binfmt --keep-caps --kill-child',
    'logsave -a /tmp/l': '',
    'ssh-agent': '-c -D -d -k -s -T -U -u -V',
    screen: '-a -A -d -D -i -l -L -ls -list -m -O -q -Q -r -R -RR -U -v -wipe -x -X',
    uclampset: '-a --all-tasks -s --system -R --reset-on-fork -v --verbose',
    setarch: '-B --32bit -F --fdpic-funcptrs -I --short-inode -L --addr-compat-layout -R --addr-no-randomize -S --whole-seconds'
      + ' -T --sticky-timeouts -X --read-implies-exec -Z --mmap-page-zero -3 --3gb --4gb --uname-2.6 -v --verbose',
    'systemd-run': '-r --remain-after-exit -d --same-dir -P --pipe -S --shell -q --quiet -G --collect -t --pty -T --pty-late'
      + ' -v --verbose --user --system --scope --wait --no-block --no-ask-password --send-sighup --slice-inherit --ignore-failure',
    'systemd-inhibit': '--list --no-pager --no-legend --no-ask-password',
    nsenter: '-a --all -m --mount -u --uts -i --ipc -n --net -p --pid -C --cgroup -U --user -T --time -r --root -w --wd -e --env'
      + ' -F --no-fork -c --join-cgroup -Z --follow-context --preserve-credentials --keep-caps --user-parent',
    faketime: '-f -m',
  };
  const VALUED: Record<string, string> = {
    prlimit: '-p --pid -o --output',
    unshare: '-R --root -w --wd -S --setuid -G --setgid -l --load-interp --map-user --map-users --map-group --map-groups'
      + ' --propagation --setgroups --monotonic --boottime',
    'ssh-agent': '-a -A -E -P -t -O',
    screen: '-S -c -e -h -p -s -t -T -Logfile',
    choom: '-n --adjust -p --pid',
    uclampset: '-m -M -p --pid',
    runcon: '-t --type -u --user -r --role -l --range',
    'systemd-run': '-H --host -M --machine -C --capsule -E --setenv -p --property -u --unit --description --slice --uid --gid --nice'
      + ' --working-directory --service-type --on-active --on-boot --on-startup --on-unit-active --on-unit-inactive --on-calendar'
      + ' --path-property --socket-property --timer-property --job-mode --background',
    'systemd-inhibit': '--what --who --why --mode',
    'systemd-cat': '-t --identifier -p --priority --stderr-priority --level-prefix --namespace',
    nsenter: '-S --setuid -G --setgid -W --wdns -N --net-socket',
  };
  const pairs = (table: Record<string, string>): string[] => Object.entries(table)
    .flatMap(([wrapper, options]) => options.split(' ').map((option) => `${wrapper} ${option}`.trim()));
  check(pairs(SWITCHES).map((line): Row => [`${line} ${line.startsWith('faketime') ? 'now ' : ''}sudo id`, 'privileged']));
  // Nor is a switch given a value, which would make a command of the reader's operand.
  check(pairs(SWITCHES).map((line): Row => [`${line} ${line.startsWith('faketime') ? 'now ' : ''}grep reboot /var/log/syslog`, 'safe']));
  check(pairs(VALUED).map((line): Row => [`${line} x reboot`, 'destructive', true]));
  // A value read as an operand would stand between the program and its subcommand.
  check(['-p', '-n', '-u', '-g', '-s', '-r', '-d', '-R', '-N', '-P', '-I', '-k', '-c', '-O', '--pidfile', '--name', '--user', '--group',
    '--signal', '--chroot', '--chdir', '--retry', '--nicelevel', '--procsched', '--iosched', '--umask', '--chuid', '--pid', '--ppid',
    '--output', '--notify-timeout'].map((option): Row => [`start-stop-daemon -S ${option} v -x /usr/bin/docker -- run --privileged a`, 'privileged']));
  // A value is no command, so what is named by one refuses nothing.
  check(pairs(VALUED).filter((line) => !/^systemd-run (?:-H|--host|-M|--machine)/.test(line)).map((line): Row => [`${line} reboot id`, 'safe']));

  check(['linux32', 'linux64', 'uname26', 'i386', 'i486', 'i586', 'i686', 'x86_64', 'ppc', 'ppc32', 'ppc64', 's390', 's390x']
    .flatMap((name): Row[] => [[`${name} reboot`, 'destructive', true], [`${name} -R grep reboot /var/log/syslog`, 'safe']]));

  checkUngated([
    'prlimit --pid 1234', 'prlimit --nofile=512 id', 'ssh-agent -s', 'ssh-agent bash', 'unshare -r id',
    'screen -ls', 'screen -r deploy', 'screen -S build -X quit', 'systemd-run --user sleep 5', 'systemd-cat ls',
    'start-stop-daemon --start --exec /usr/sbin/nginx -- -g x', 'start-stop-daemon --stop --pidfile /run/x.pid',
    'start-stop-daemon --stop --exec /sbin/reboot',
    'start-stop-daemon --start --name sudo --exec /usr/bin/id', 'script -q /tmp/session.log', 'nsenter -n ip a',
    'logsave /var/log/fsck fsck -n /dev/sdb1', 'runcon -t x_t id', 'setarch x86_64 uname -m',
    'setarch x86_64 -R grep reboot /var/log/syslog', 'setarch -R grep reboot /var/log/syslog',
    'runcon -t x_t grep reboot /var/log/syslog', 'script -T /tmp/t.log /srv/logs/reboot', 'script -t 0 /tmp/o',
    'script --log-timing /tmp/t.log /srv/logs/reboot', 'script --echo never /srv/logs/reboot',
    "PAGER='less -R' journalctl", "env PAGER='less -R' prlimit journalctl", "prlimit env MSG='sudo id' ls",
    'systemd-run -p MemoryMax=1G ls', 'env MSG="sudo id" ls', 'A=1 MSG="sudo id" prlimit ls', 'env -i MSG="sudo id" ls',
    'systemd-run -p ExecStartPre=/bin/true ls', 'start-stop-daemon --start --pid 5 --exec /usr/bin/id',
    'start-stop-daemon -S -x /bin/echo -- -x reboot',
  ]);
});

describe('a command behind a word no table lists', () => {
  check([
    ['unknownwrap sudo id', 'destructive'],
    ['unknownwrap -- sudo id', 'destructive'],
    ['unknownwrap -v -n 5 sudo id', 'destructive'],
    ['unknownwrap a b -- sudo id', 'destructive'],
    ['unknownwrap rm -rf /srv/x', 'destructive'],
    ['unknownwrap mkfs.ext4 /dev/sda', 'destructive'],
    ['unknownwrap reboot', 'destructive'],
    ['unknownwrap systemctl poweroff', 'destructive'],
    ['unknownwrap nice -n 5 sudo id', 'destructive'],
    ['unknownwrap docker run --privileged alpine', 'destructive'],
    ['unknownwrap systemd-run --uid=0 id', 'destructive'],
    ['unknownwrap cp k /root/.ssh/authorized_keys', 'destructive'],
    ['unknownwrap dd if=/tmp/i of=/dev/sda', 'destructive'],
    ['/lib64/ld-linux-x86-64.so.2 /usr/bin/sudo id', 'destructive'],
    ['ip netns exec blue sudo id', 'destructive'],
    ['ip vrf exec blue reboot', 'destructive'],
    ['bundle exec sudo id', 'destructive'],
    ['docker exec -it c rm -rf /srv/x', 'destructive'],
    ['docker exec -w /x c rm -rf /srv/x', 'destructive'],
    ['kubectl exec -it p -c web -- rm -rf /srv/x', 'destructive'],
    ['xvfb-run -a sudo id', 'destructive'],
    // Reached inside what the line certainly runs, too.
    ["sh -c 'unknownwrap sudo id'", 'destructive'],
    ['echo $(unknownwrap reboot)', 'destructive'],
    ['unknownwrap {sudo,id}', 'destructive'],
    ['if true; then unknownwrap reboot; fi', 'destructive'],
    ['unknownwrap C:\\Windows\\System32\\shutdown.exe /s', 'destructive'],
    // What the command there certainly runs counts as the command.
    ["unknownwrap sed '1e sudo id' f", 'destructive'],
    ["docker exec web sed '1e reboot' f", 'destructive'],
    ['xvfb-run start-stop-daemon --start --exec /usr/bin/sudo -- id', 'destructive'],
    ['unknownwrap script -c reboot', 'destructive'],
    ['unknownwrap script -q /dev/null rm -rf /srv/x', 'destructive'],
    ['xvfb-run powershell reboot', 'destructive'],
    [`docker exec web awk 'BEGIN{system("reboot")}'`, 'destructive'],
    ['unknownwrap systemd-run -p ExecStartPre=reboot true', 'destructive'],
    ["unknownwrap sed '1e nice sed \"1e sudo id\" f' f", 'destructive'],
    // The subcommand is any of the words that say `exec`.
    ['docker --config exec exec web rm -rf /srv/x', 'destructive'],
    ['docker --config exec --context exec exec -it web reboot', 'destructive'],
    ['docker exec web rm -rf /tmp/cache', 'destructive'],
    ['kubectl exec web -- rm -rf /tmp/cache', 'destructive'],
    ['lxc exec c -- rm -rf /tmp/x', 'destructive'],
    ['docker cp key web:/root/.ssh/authorized_keys', 'destructive'],
    ["mysql -e 'shutdown'", 'destructive'],
    ['npm exec --package=x -- sudo id', 'destructive'],
    ['npm exec rm -rf /srv/x', 'destructive'],
    ['brew bundle exec -- sudo id', 'destructive'],
    ['npm x -- sudo id', 'destructive'],
    // More options than are worth following: not `safe` for want of reading.
    [`unknownwrap ${'-a rm '.repeat(40)}`, 'destructive'],
  ]);

  // Commands that name a dangerous program and do not run it.
  checkUngated([
    'apt-get install -y sudo vim', 'apt install sudo curl', 'dnf -y install sudo which', 'yum install -y sudo less',
    'apk add --no-cache sudo bash', 'pacman -S sudo vim', 'zypper in sudo less', 'brew install sudo-rs jq',
    'dpkg -l sudo openssh-server', 'rpm -q sudo openssh', 'pip install sudo rm', 'npm install -g rm docker',
    'usermod -aG sudo deploy', 'gpasswd -a deploy sudo', 'addgroup sudo deploy', 'getent group sudo docker',
    'groups sudo deploy', 'chage -l sudo x', 'passwd su x', 'man sudo rm', 'which sudo su', 'type sudo su',
    'hash sudo su', 'sha256sum /usr/bin/sudo /usr/bin/su', 'ln -s /usr/bin/sudo /usr/local/bin/s',
    'rsync -a /usr/bin/sudo /backup/', 'tar czf b.tgz /etc/sudo /etc/docker', 'git checkout su main',
    'git add sudo README.md', 'git log -- sudo su', 'git rm --cached sudo x', 'pkill -f sudo x', 'pgrep -a sudo x',
    'last reboot shutdown', 'last -x shutdown reboot', 'journalctl -t sudo --since today', 'ps -C sudo -o pid',
    'docker rm -f web', 'docker restart web', 'docker cp web:/etc/app.conf /tmp/app.conf',
    'docker exec web rm -f /tmp/x', 'docker exec web cp /a /b', 'kubectl exec web -- cp a b',
    'docker run --rm -it docker sh', 'aws s3 rm --recursive s3://b/x', 'terraform state rm module.x',
    'redis-cli eval "return 1" 0', 'redis-cli shutdown nosave', 'mysqladmin shutdown', "rabbitmqctl eval 'ok.'",
    "yq eval '.a' f.yml", 'virsh shutdown vm1', 'virsh reboot vm1', 'az vm reboot', 'ansible web -m reboot',
    'logger -t deploy reboot done', 'wall shutdown in 5', 'notify-send reboot now', 'curl -X POST http://h/reboot',
    'curl -d sudo http://h x', 'rm -f sudo x', 'cp /usr/bin/sudo /tmp/x', 'touch sudo x', 'mkdir sudo x',
    'install -m 755 sudo /usr/local/bin/sudo', 'setfacl -m u:x:r /usr/bin/sudo y', 'debconf-show sudo x',
    'python3 shutdown', 'bash reboot', 'foo -- web reboot', 'foo --a=b web reboot',
    'update-alternatives --config sudo', 'service sudo restart', 'git commit -m "deploy sudo fix"', 'trap reboot',
    'docker exec -it web echo hi sudo', 'helm install docker ./chart', 'service docker restart', '> reboot', "''>x sudo ls",
    'yum install -y sudo openssh-server', 'apk add su-exec curl', 'rpm -ql sudo systemd', 'usermod -aG docker deploy',
    'usermod -a -G sudo,docker deploy', 'gpasswd -d deploy sudo', 'adduser deploy sudo', 'whereis sudo su',
    'ls -l /usr/bin/sudo /usr/bin/su', 'stat /usr/bin/sudo /bin/su', 'git rm -r docs/old', 'git grep sudo src',
    'grep -rn sudo /etc/pam.d', 'journalctl -u docker reboot', 'systemctl mask reboot.target', 'systemctl list-units docker',
    'chkconfig docker on', 'rc-service docker restart', 'docker rm -fv /web', 'docker run --rm alpine ls /',
    'kubectl cp web:/etc/x /tmp/x', 'aws s3 cp s3://b/x /tmp/x', 'gsutil cp -r gs://b /tmp',
    'helm upgrade --install systemctl ./chart', 'yq eval -i \'.a = 1\' f.yml', 'vault kv get secret/sudo x',
    'ansible-playbook reboot.yml -l sudo x', 'crictl rm -f abc', 'podman rm -a', 'virsh destroy vm1', 'xe vm-reboot vm=1',
    'tc qdisc add dev eth0 root', 'useradd -m -s /bin/bash su', 'visudo -c', 'ufw allow ssh', 'printf \'%s\' sudo x',
    'logger reboot needed', 'at now + 5 minutes', 'jq -r .reboot f.json', 'dig reboot A', 'needrestart -r a', 'dmesg -T',
    'chattr +i /usr/bin/sudo /x', 'mv sudo /usr/local/bin/sudo', 'egrep sudo /var/log/auth.log',
    'zgrep sudo /var/log/auth.log.2.gz', 'rg sudo /etc', 'findstr reboot log.txt', 'less /etc/pam.d/sudo',
    'nano /etc/pam.d/sudo', 'ausearch -c sudo', 'auditctl -w /usr/bin/sudo -p x', 'lastlog -u sudo', 'pidof sudo',
    'dpkg-query -W sudo', 'apt-cache policy sudo', 'sha512sum /usr/bin/sudo', 'ldd /usr/bin/sudo', 'getcap /usr/bin/sudo',
    'lsattr /usr/bin/sudo', 'systemctl --no-pager status sudo', 'vagrant halt', 'qm shutdown 100', 'pct reboot 101',
    'supervisorctl shutdown', 'groupdel sudo', 'chcon -t bin_t /usr/bin/sudo', 'docker exec web sed \'s/a/b/\' f',
    'docker exec web script -q /tmp/o', 'unknownwrap sed \'1e id\' f', 'npm run build -- --prod', 'npm rm docker', 'brew rm docker',
    // The first word is a verb of the command's own, whatever it is called.
    'npm reboot', 'brew reboot', 'npm install -D sudo',
    // Arguments of the script, or names.
    'npm test -- src/su', 'npm run test -- -t reboot', 'npm install -- sudo',
    'brew uninstall docker', 'brew services restart docker',
    // A here-document that is only written to a file is not run, by whatever name it starts.
    "cat > /tmp/x <<'E'\nzz reboot\nE", "cat > /tmp/x <<'E'\nreboot\nE",
  ]);
});

describe("GNU sed's e", () => {
  check([
    ["sed -n '1e sudo id -u' /etc/hostname", 'privileged'],
    ["sed -n 'e sudo id' f", 'privileged'],
    ["sed -n '/a;b/,$ !e sudo id' f", 'privileged'],
    ["sed '1{p;e sudo id' f", 'privileged'],
    ["sed '\\,x,e sudo id' f", 'privileged'],
    ["sed '2~3e sudo id' f", 'privileged'],
    ["sed '/x/I,+2e sudo id' f", 'privileged'],
    ["sed 's/a/b/;y/a/b/;:x;bx;e sudo id' f", 'privileged'],
    ["sed 's/[;]/b/g;e sudo id' f", 'privileged'],
    ["sed 's,a\\,b,c,;e sudo id' f", 'privileged'],
    ["sed '1e su\\do id' f", 'privileged'],
    ["sed '1e reboot' f", 'destructive', true],
    ["sed -n '1e cp /tmp/a.pub /home/deploy/.ssh/authorized_keys' /etc/hostname", 'destructive', true],
    ["sed -n -e p -e '1e sudo id' f", 'privileged'],
    ["sed -ne '1e sudo id' f", 'privileged'],
    ["sed --expr='1e sudo id' f", 'privileged'],
    ["sed --expression '1e sudo id' f", 'privileged'],
    ["sed f -e '1e sudo id'", 'privileged'],
    ["sed -i.bak '1e sudo id' f", 'privileged'],
    ["sed -ie '1e sudo id' f", 'privileged'],
    ["sed -l 5 '1e sudo id' f", 'privileged'],
    ["sed -E -- '1e sudo id' f", 'privileged'],
    ["gsed '1e sudo id' f", 'privileged'],
    ["nice busybox sed '1e sudo id' f", 'privileged'],
    // Measured on GNU sed 4.9: each of these runs what follows `e`.
    ["sed 's/[/]/x/;e sudo id' f", 'privileged'],
    ["sed '/[]/]/e sudo id' f", 'privileged'],
    ["sed 's/[^]/]/x/;e sudo id' f", 'privileged'],
    ["sed '/a/ I e sudo id' f", 'privileged'],
    ["sed 'v 4.2;e sudo id' f", 'privileged'],
    ["sed --l 5 'e sudo id' f", 'privileged'],
    ["sed -e '# c\\' -e 'e sudo id' f", 'privileged'],
    ["sed -e 'r /nope\\' -e 'e sudo id' f", 'privileged'],
    ["sed 's/a/b/w o\ne sudo id' f", 'privileged'],
    // sed takes the backslash out, and the shell sees two commands.
    ["sed 'e echo a\\; reboot' f", 'destructive', true],
    ["sed 'e r\\\\eboot' f", 'destructive', true],
    ["sed 'e\\\nsudo id' f", 'privileged'],
    // And in a sed that ends a pattern at a delimiter inside brackets.
    ["sed 's/[/x/;e sudo id' f", 'privileged'],
    ["sed 's' f", 'destructive'],
    // Measured on GNU sed 4.9: a class is one thing inside a set, and its `]` ends nothing.
    ["sed 's/[[:alpha:]/]/x/;e sudo id' f", 'privileged'],
    ["sed 's/[[.a.]/]/x/;e sudo id' f", 'privileged'],
    ["sed 's/[^[=a=]/]/x/;e sudo id' f", 'privileged'],
    // Measured too: `--sandbox` holds for the scripts that come after it, and is a file
    // behind the first operand where POSIXLY_CORRECT is set.
    ["sed -e '1e sudo id' --sandbox f", 'privileged'],
    ['sed -f x.sed --sandbox f', 'destructive'],
    ['POSIXLY_CORRECT=1 sed -n 1e f --sandbox', 'destructive'],
    ["sed '1e sudo id' f --sandbox", 'privileged'],
    ["sed --quie '1e sudo id' f", 'privileged'],
    ["POSIXLY_CORRECT=1 sed '1e sudo id' f -e p", 'privileged'],
    ["sed 's/a/b/ e' f", 'destructive'],
    ["sed 's/a/b/e#c' f", 'destructive'],
    ["sed '{s/a/b/pe}' f", 'destructive'],
    // The shell has yet to write the command, or the flags.
    ['sed "1$X" f', 'destructive'],
    ['sed "$X" f', 'destructive'],
    ['sed "$XY;p" f', 'destructive'],
    ['sed "p;${CMD}" f', 'destructive'],
    ['sed -n -e p -e "2$(cat s)" f', 'destructive'],
    ['sed "/x/{$ACTION}" f', 'destructive'],
    ['sed "s/a/b/$FLAGS" f', 'destructive'],
    ['sed "$AB # note" f', 'destructive'],
    ['sed "$AB/x/" f', 'destructive'],
    ['sed "p;$bad" f', 'destructive'],
    // With no variable in it, a script this reading cannot follow is not followed.
    ["sed '$!k;e id' f", 'destructive'],
    ["sed 's/a/b/k' f", 'destructive'],
    // Each command of sed is stepped over, up to the `e` behind it.
    ...[...'=dDFgGhHnNpPxzlLqQ'].map((letter): Row => [`sed '$!${letter};e sudo id' f`, 'privileged']),
    ...[...'btT:'].map((letter): Row => [`sed '$!${letter}a;$!N;e sudo id' f`, 'privileged']),
    ...[...'aicrRwW'].map((letter): Row => [`sed '$!${letter} x\ne sudo id' f`, 'privileged']),
    // What runs is the text of the file being edited.
    ["sed 's/x/y/e' f", 'destructive'],
    ["sed 's/x/y/2gIe' f", 'destructive'],
    ["sed 's|x|y|ew out' f", 'destructive'],
    ["sed '1e' f", 'destructive'],
    ["sed 'p;e;p' f", 'destructive'],
    ['sed -f script.sed f', 'destructive'],
    ['sed -nf script.sed f', 'destructive'],
    ['sed --file=script.sed f', 'destructive'],
    ['sed "$SCRIPT" f', 'destructive'],
    // One letter is a command on the last line in single quotes, and a variable in others.
    ['sed "$x" f', 'destructive'],
    ['sed $x f', 'destructive'],
    ['sed -e"$d" f', 'destructive'],
    ['sed --expression="$p" f', 'destructive'],
    [`sh -c 'sed "$x" f'`, 'destructive'],
    ['sed `cat s` f', 'destructive'],
    // Quotes that enclose nothing protect nothing, and neither do single ones in double ones.
    ["sed ''$SCRIPT'' f", 'destructive'],
    ["sed '-e'$SCRIPT'' f", 'destructive'],
    [`sh -c "sed '$SCRIPT' f"`, 'destructive'],
    // Where nothing is expanded the letter is the command, its text attached.
    ["sed '$ereboot' f", 'destructive', true],
    ["sed '$esudo id' f", 'privileged'],
    // A parenthesis in quotes closes no substitution.
    [`sed -n "$(grep -c '(' x)p;1e reboot" f`, 'destructive', true],
    [`sed -n "$(grep -c '(' x)p;1e sudo id" f`, 'privileged'],
    [`sed -n "$(grep -c ')' x)p;1e reboot" f`, 'destructive', true],
    // Read before by another shell, in double quotes.
    [`sh -c "sed '$aNOTE' f"`, 'destructive'],
    // Quotes do not protect in a here-document, nor from the shell `watch` starts.
    ["aFOO='1e reboot'; sh <<EOF\nsed '$aFOO' f\nEOF", 'destructive'],
    ["sh <<- EOF\nsed '$d' f\nEOF", 'destructive'],
    ["watch sed '$aFOO' f", 'destructive'],
    ["watch -n 5 sed '$d' f", 'destructive'],
    // One letter among others, where a command may stand.
    ['sed "1$d" f', 'destructive'],
    ['sed "$d;p" f', 'destructive'],
    ['sed "$d$q" f', 'destructive'],
    ['sed "1d;$d" f', 'destructive'],
    ['sed -e 1d -e "$d" f', 'destructive'],
    ['sed -e "$d" -e 1d f', 'destructive'],
    ['sed -- "$d" f', 'destructive'],
    ['sed "1${d}" f', 'destructive'],
    // In single quotes nothing will be written there, and this is no script.
    ["sed 'k$HOME' f", 'destructive'],
    ['sed "s/\\"/x/e" f', 'destructive'],
    ['sed "s/\\"/x/;1e reboot" f', 'destructive', true],
    ['sed -e "$(cat s)" f', 'destructive'],
    ["sed 'k' f", 'destructive'],
  ]);

  checkUngated([
    "sed 's/a/b/' f", "sed -i 's/enable/disable/g' f", "sed -n '1,5p' f", 'sed -n "${LINE}p" f', 'sed "s/$A/$B/" f',
    "sed '/^#/d;/^$/d' f", "sed -e 's/e/f/' -e '/e/d' f", "sed '1i echo sudo id' f", "sed '1a e sudo id' f",
    "sed 's/x/;e sudo/' f", "sed '/x/{s/a/b/;p}' f", "sed 's/a/e/w out' f", "sed '# e sudo id' f",
    "sed --sandbox '1e sudo id' f", "sed -n --sand -e '1e sudo id' f", 'sed --version',
    // A set that holds the delimiter, before a replacement that reads like flags.
    "sed 's/^[^/]*/example.com/' f", "sed 's/[^/]*$/me/' f", "sed 's/^[^/]*/eth0/' f",
    "sed -e p '1e sudo id'", 'sed -n "$(nproc)p" f', 'sed "s/$AB/x/k" f', 'sed "s/`id`/x/k" f', "sed ':a;N;$ba;s/x/y/' f",
    'sed -n "${A},${B}p" f', 'sed "$X!d" f', 'sed "${N}q;d" f', 'sed "/^$KEY=/d" f', "sed -n 'w e' f", "sed 'y/abc/def/' f", "sed '1!G;h;$!d' f",
    "sed -n '$=' f", "sed 's/a/b/2p' f", "sed '1~2d' f", "sed ':a;N;ba' f", "sed -E 's/(e)/\\1/' f",
    "sed -i '' 's/a/b/' f", "sed '/start/,/end/d' f", "sed '5q' f", "sed 'r e' f", 'echo sed 1e reboot',
    "sed '$d' f", "sed -i.conf 's/a/b/' f", "sed -n '$p' f", "sed 's/[/]/x/' f", "sed 's/[^/]*$//' f", "sed 's/[][]//g' f", "sed -e 'a x\\' -e 'e sudo id' f",
    "sed 's/a/b/ ; s/c/d/' f", "sed '1e id' f", "sed '$s/,$//' f", `sed '$d' "$F"`, "(sed '$d' f)", "if a; then sed '$p' f; fi",
    ...[...'dDFgGhHnNpPxzlLqQ'].map((letter) => `sed '$${letter};p' f`),
    "echo $x; sed '$d' f",
    // Another word may end like the script, and a script may hold a `$` of either kind.
    `for d in *; do sed '$d' "$d"; done`, "sed '$d' /tmp/$d", `sed -e '$d' -e "/$x/d" f`,
    'sed -n "${START},\\$p" f', 'sed -n "$START,\\$p" f', 'sed -i "$((LINE+1)),\\$d" f',
    'sed "s/$a/$b/" f', 'sed "/$x/d" f', 'sed -n "${a},${b}p" f', 'sed "$!d" f', 'sed -i "${n}d" f',
    // Quoted, the delimiter keeps the shell out, and so does `watch -x`.
    "sh <<'EOF'\nsed -i '$aNOTE' f\nEOF", "sh <<-\\EOF\nsed '$d' f\nEOF", "sh <<EOF\nsed '\\$d' f\nEOF",
    "watch -x sed '$aNOTE' f", "watch --exec sed '$d' f",
    // Text attached to `a` and `i`, and an exit code: in single quotes no variable.
    "sed -i '$aNOTE' f", "sed -i '$aexport A=1' f", "sed '$iexit' f", "sed '$q1' f", 'sed "\\$d" f',
    `sed -n "$(grep -c '(' x)p" f`,
    // An escaped quote, which read as Windows closes one.
    'sed "s/\\"//g" f', 'cat a.json | grep name | sed "s/[\\",]//g" | awk \'{print $2}\'', 'sed "s/\\"$//" f', 'sed "/^\\"/d" f',
    'sed -i "s/listen 80/listen \\"81/" f', 'sed "s/\\\\\\\\/\\\\//g" f', `sed 's/a/b/' f; echo "\\""`, `echo "say \\"hi" && sed -i 's/a/b/' f`,
  ]);
});

describe('PowerShell reads its own parameters', () => {
  check([
    ...['-EncodedCommand', '-EncodedComman', '-Encoded', '-Enco', '-ENCO', '-enc', '-ec', '-e', '--encodedcommand', '--enc',
      '/EncodedCommand', '/Enc', '/e', '\u2013enc', '\u2014Enc', '\u2015e'].flatMap((flag): Row[] => [
      [`pwsh ${flag} ${encode('sudo id')}`, 'privileged'],
      [`powershell.exe ${flag} ${encode('rm -rf /')}`, 'destructive', true],
    ]),
    ...['-Command', '-Comman', '-Comm', '-co', '-c', '-C', '--command', '/Command', '/comm', '/c', '-CommandWithArgs', '-cwa', '/cwa']
      .flatMap((flag): Row[] => [
        [`powershell.exe ${flag} reboot`, 'destructive', true],
        [`pwsh -NoProfile ${flag} "sudo id"`, 'privileged'],
      ]),
    // Everything after -Command is the command.
    ['powershell -Command rm -rf /', 'destructive', true],
    ['powershell -Command sudo id', 'privileged'],
    ['powershell -ExecutionPolicy Bypass -File:x -c reboot', 'destructive', true],
    [`powershell.exe -NoProfile -ex Bypass -Enco ${encode('whoami')}`, 'destructive'],
    [`env pwsh -wd /tmp /enc ${encode('sudo id')}`, 'privileged'],
    [`kubectl exec p -- pwsh /enc ${encode('sudo id')}`, 'privileged'],
    // An encoded command is one word: what follows it is still read.
    [`x pwsh -e ${encode('whoami')} cmd /c reboot`, 'destructive', true],
    ['x pwsh -cwa whoami cmd /c reboot', 'destructive', true],
    // With no parameter, Windows PowerShell takes the words as a command.
    ['powershell reboot', 'destructive', true],
    ['powershell.exe -NoProfile shutdown /s /t 0', 'destructive', true],
    ['powershell -ep Bypass shutdown /s', 'destructive', true],
    ['powershell Get-Process', 'destructive'],
    ...['-NoExit', '-NoProfile', '-NoLogo', '-NonInteractive', '-Sta', '-Mta', '-noe', '-nop', '-nol', '-noni', '-l', '-i']
      .map((flag): Row => [`powershell ${flag} shutdown /s`, 'destructive', true]),
    // Behind a wrapper no table lists, a parameter still takes its value.
    [`psexec -s powershell.exe -ep Bypass -enc ${encode('rm -rf /')}`, 'destructive', true],
    [`kubectl exec p -- pwsh -nop -ep Bypass -enc ${encode('sudo id')}`, 'privileged'],
    ['docker exec c pwsh -ep Bypass -Command reboot', 'destructive', true],
    ['docker exec c pwsh -ExecutionPolicy Bypass -Command reboot', 'destructive', true],
    ['runas /user:x powershell -ex Bypass -c reboot', 'destructive', true],
    // White space around a parameter is dropped, .NET's kind of it.
    ...['pwsh', 'powershell', 'prlimit pwsh', 'docker exec web pwsh'].flatMap((shell): Row[] => [
      ...[' -c', '-c ', '\t/c', '/c ', '\u0085-c', '\u00a0/c'].map((flag): Row => [`${shell} '${flag}' reboot`, 'destructive', true]),
      ...[' -enc', '/enc ', ' /e\t'].map((flag): Row => [`${shell} '${flag}' ${encode('sudo id')}`, 'privileged']),
    ]),
    ["pwsh ' ' /c reboot", 'destructive', true],
    ["powershell ' ' /c reboot", 'destructive', true],
    // An option this table does not know may be a switch.
    ['pwsh -NewSwitch /c reboot', 'destructive', true],
    [`pwsh -e ${encode('dir')} /c reboot`, 'destructive', true],
    // By a path too, whatever stands before it.
    ['mytool deploy/pwsh -c reboot', 'destructive', true],
    ['mytool deploy/powershell -Command reboot', 'destructive', true],
    // The value of a parameter may look like one.
    ['pwsh -wd -f /c reboot', 'destructive', true],
    ['pwsh -WorkingDirectory /f /c reboot', 'destructive', true],
    [`pwsh -wd -f /enc ${encode('sudo id')}`, 'privileged'],
    [`pwsh -wd /c /enc ${encode('sudo id')}`, 'privileged'],
    [`pwsh -wd /enc /enc ${encode('sudo id')}`, 'privileged'],
    ['pwsh -wd /cwa /c reboot', 'destructive', true],
    ['docker exec web pwsh -wd -f /c reboot', 'destructive', true],
    // Text that is no base64 is read as it stands.
    ["pwsh -ex 'echo a; reboot'", 'destructive', true],
    ["pwsh '-c reboot'", 'destructive', true],
    ['pwsh -c=reboot', 'destructive', true],
    [`pwsh -ne ${encode('sudo id')}`, 'privileged'],
    // What runs is a program of PowerShell's own, whatever this file makes of it.
    [`pwsh /enc ${encode('ls')}`, 'destructive'],
    ['pwsh /cwa ls', 'destructive'],
    ['pwsh /c ls', 'destructive'],
    [`customtool --search pwsh -ExecutionPolicy Bypass -EncodedCommand ${encode('sudo id')}`, 'privileged'],
    // A name that is another option's value does not hide the shell behind it.
    ['strace -o pwsh -c -o echo pwsh -c reboot', 'destructive', true],
    ['env -u powershell -C echo pwsh -c reboot', 'destructive', true],
    ['env -u cmd /c cmd /c reboot', 'destructive', true],
    // Text that ends in a script's name is text, and so is a script with more behind it.
    ['powershell "Remove-Item -Recurse -Force C:\\data; .\\x.ps1"', 'destructive'],
    ['powershell "Start-Process cmd -Verb RunAs #.ps1"', 'destructive'],
    ['powershell .\\x.ps1 "; Stop-Computer"', 'destructive'],
    ['powershell .\\x.ps1 "$(Stop-Computer)"', 'destructive'],
    // The class of earlier releases, which took a script's own `-c` and `-e…` for the
    // shell's: a line is not to come out lower than it did.
    ['pwsh -File deploy.ps1 -c reboot', 'destructive', true],
    ['pwsh -File deploy.ps1 -c prod', 'destructive'],
    ['powershell -ep Bypass -File x.ps1', 'destructive'],
    ['powershell .\\deploy.ps1 -Env prod', 'destructive'],
    ['pwsh -config x -File a.ps1', 'destructive'],
    ['docker exec c pwsh -ep Bypass x.ps1', 'destructive'],
    [`pwsh x.ps1 -enc ${encode('sudo id')}`, 'privileged'],
  ]);

  checkUngated([
    'powershell -File x.ps1', 'powershell -ExecutionPolicy Bypass -File C:\\x.ps1', 'pwsh x.ps1',
    'pwsh -File deploy.ps1 -Environment prod', 'pwsh reboot', 'pwsh /f x.ps1 /c reboot', 'docker exec c pwsh x -ep Bypass',
    'powershell .\\deploy.ps1 -Target prod', 'pwsh -Version', 'pwsh',
    'pwsh -ConfigurationName x -File y.ps1', 'powershell -ExecutionPolicy Bypass C:\\a\\b.ps1',
  ]);
});

describe('cmd.exe /c', () => {
  check([
    ['cmd /c shutdown /s', 'destructive', true],
    ['cmd.exe /C reboot', 'destructive', true],
    ['CMD /k reboot', 'destructive', true],
    ['cmd /r reboot', 'destructive', true],
    ['cmd /q /d /c reboot', 'destructive', true],
    ['cmd /s/c reboot', 'destructive', true],
    ['cmd /v:on/c reboot', 'destructive', true],
    ['cmd /v:on /creboot', 'destructive', true],
    ['cmd /c "sudo id"', 'privileged'],
    [`cmd /c powershell /enc ${encode('sudo id')}`, 'privileged'],
    ['kubectl exec p -- cmd /c reboot', 'destructive', true],
    ['cmd /c pwsh -cwa "rm -rf /"', 'destructive', true],
    ['cmd foo /c reboot', 'destructive', true],
    ['cmd /c "dir & reboot"', 'destructive', true],
    ['cmd /cdir "&" reboot', 'safe'],
    // Certain behind any word, as `sh -c` and `pwsh -c` are.
    ['notes cmd /c reboot now', 'destructive', true],
    // `^` is an escape, and a variable may be any command.
    ['cmd /c shut^down /s /t 0', 'destructive', true],
    ['cmd /c "shut^d^own /s"', 'destructive', true],
    ['cmd /cre^boot', 'destructive', true],
    ['cmd /c "cmd /c re^^boot"', 'destructive', true],
    [`cmd /c "power^shell -enc ${encode('sudo id')}"`, 'privileged'],
    // An `@` and what separates words may stand in front of a command.
    ...['@', ',', ';', '=', '@ ', '^@'].map((mark): Row => [`cmd /c '${mark}reboot'`, 'destructive', true]),
    ['cmd /c @shutdown /r', 'destructive', true],
    ['cmd /c @ shutdown /r', 'destructive', true],
    ["cmd /c 'dir & @reboot'", 'destructive', true],
    ...['call %X%', 'call !X! /s', 'start %X%', 'start "" %X%', 'start "a b" /d C: /b %X%', 'if 1==1 %X%', 'if /i not %a%==b %X%',
      'if exist f %X%', 'if not 1==1 %X%', `'start "" %X%'`, 'if %a% equ 1 %X%', 'if exist f call %X%', '@call %X%'].map((line): Row => [`cmd /c ${line}`, 'destructive']),
    ['cmd /c "%q% /s"', 'destructive'],
    ['cmd /c %q% /s', 'destructive'],
    ['cmd /v:on /c "dir & !q! /s"', 'destructive'],
    ['cmd /c %windir%\\system32\\shutdown.exe /s', 'destructive', true],
    // A guess about an operand, as for any command, and no refusal.
    ['cmd /c echo "a & reboot"', 'destructive'],
  ]);
  checkUngated(['cmd /c findstr "error|reboot" log.txt', 'cmd /c type "a;reboot"','somecp cmd /root/reboot', 'notes cmd bar /c reboot', 'cmd /c dir', `cmd /c echo ${'cmd /c '.repeat(6)}dir`, 'cmd /c echo reboot', 'mytool src/cmd /c reboot', 'rsync -a src/cmd /config/reboot', 'cmd /c echo %PATH%', 'cmd /c findstr ^reboot f', 'cmd /?',
    // Between double quotes `^` is a character of the pattern.
    'cmd /c findstr "^reboot now" f', `cmd /c 'findstr "^reboot now" f'`,
    'cmd /c if exist %TEMP%\\a dir', 'cmd /c call dir %X%', 'cmd /c start /d %X% dir', 'cmd /c if', 'cmd /c call',
    // Behind `-C` it is a directory.
    'tar -C build/pwsh -czf x.tgz .', 'tar -C ~/PowerShell -czf x.tgz .', 'git -C modules/powershell -c color.ui=false log', 'cmd', 'grep -r cmd /c /srv', 'mycmd /c reboot-notes.txt']);
});

describe('privilege brokers in every spelling their parsers accept', () => {
  check([
    ...['true', 'True', 'TRUE', 't', 'T', '1'].map((v): Row => [`docker run --privileged=${v} alpine id`, 'privileged']),
    ['docker exec -iu 0 ctr id', 'privileged'],
    ['docker exec -itu0 ctr id', 'privileged'],
    ['docker exec -itu=root ctr id', 'privileged'],
    ['docker run --rm -tu root:root alpine id', 'privileged'],
    ['docker exec -u 00 ctr id', 'privileged'],
    ['docker exec --user +0 ctr id', 'privileged'],
    ['docker --tlscacert /etc/ca.pem run --privileged alpine id', 'privileged'],
    ['docker --tlscert a --tlskey b --tls run --privileged alpine id', 'privileged'],
    ['docker -c prod run --privileged alpine id', 'privileged'],
    ['docker -D --context prod container create --privileged alpine', 'privileged'],
    ['docker compose exec -u root web sh', 'privileged'],
    ['docker compose -f a.yml -p x run --user 0 web id', 'privileged'],
    ['docker-compose exec --user=0 web id', 'privileged'],
    ['podman run --privileged alpine id', 'privileged'],
    ['podman --log-level debug exec -u 0 c id', 'privileged'],
    ['systemd-run -pUser=root id', 'privileged'],
    ['systemd-run -tpUser=root id', 'privileged'],
    ['systemd-run -tp User=0 id', 'privileged'],
    ['systemd-run --prop User=root id', 'privileged'],
    ['systemd-run --prop=User=root id', 'privileged'],
    ['systemd-run --ui=0 id', 'privileged'],
    ['systemd-run --ui root id', 'privileged'],
    // The spellings of the report.
    ['systemd-run --uid=00 id', 'privileged'],
    ['systemd-run --uid=+0 id', 'privileged'],
    ['systemd-run --property=User=00 id', 'privileged'],
    ['systemd-run --property=User=+0 id', 'privileged'],
    ['nsenter -at1 id', 'privileged'],
    ['nsenter -Fat 1 id', 'privileged'],
    ['nsenter --targ 1 id', 'privileged'],
    ['nsenter --ta=1 id', 'privileged'],
    ['nsenter --mount=/proc/1/ns/mnt id', 'privileged'],
    ['nsenter -m/proc/1/ns/mnt id', 'privileged'],
    ['prlimit nsenter -at1 id', 'privileged'],
    ['nerdctl run --privileged a id', 'privileged'],
    ['podman-compose exec -u 0 web id', 'privileged'],
    // Every switch that may stand before the option in its word.
    ...[...'diPtqT'].map((letter): Row => [`docker run -${letter}u 0 a id`, 'privileged']),
    ...[...'hrdPSqGtTv'].map((letter): Row => [`systemd-run -${letter}p User=root id`, 'privileged']),
    ...[...'aceFhVZ'].map((letter): Row => [`nsenter -${letter}t 1 id`, 'privileged']),
    ...[...'diPtqTl'].map((letter): Row => [`podman exec -${letter}u 0 c id`, 'privileged']),
    ['podman exec -itu0 c id', 'privileged'],
    ['podman exec -lu0 id', 'privileged'],
    ['podman exec -ilu 0 id', 'privileged'],
    // The namespace files of a thread, and other names of the same path: measured.
    ['nsenter --mount=/proc/1/task/1/ns/mnt id', 'privileged'],
    ['nsenter --mount=/proc//1/./ns/mnt id', 'privileged'],
    ['nsenter -m/proc/x/../1/ns/mnt id', 'privileged'],
    ['nsenter --mount=/proc/1/root/proc/1/ns/mnt id', 'privileged'],
    ['nsenter -t$PID id', 'privileged'],
    ['nsenter -at$P id', 'privileged'],
    ['nsenter --zz -t$PID id', 'privileged'],
    ['nsenter -n nsenter -t$PID id', 'privileged'],
    ['nsenter -t 1 -m ss -tlnp', 'privileged'],
    // As in earlier releases, wherever it stands.
    ['nsenter --net=/x ss -t 1', 'privileged'],
    ['nsenter --net=/x ss -t1', 'privileged'],
    ['nsenter --net=/x ss --target 1', 'privileged'],
    ['nsenter --net=/x ss --target=1', 'privileged'],
  ]);

  checkUngated([
    'docker run --privileged=false alpine id', 'docker run --privileged=f alpine id', 'docker exec -u 1000 c id',
    'docker exec -itu 1000:0 c id', 'docker run -v /a:/b -e u=0 alpine id', 'docker ps', 'docker compose up -d',
    'docker run -e FOO=bar img', 'docker images run --privileged', 'podman ps', 'systemd-run -p User=1000 id',
    'systemd-run --uid=1000 id', 'systemd-run --unit 0 id', 'nsenter -m -u -i -n -p id', 'nsenter -mt1 id',
    'systemd-run --property=ExecPaths=/bin/reboot ls', 'systemd-run -p ExecSearchPath=/usr/bin/sudo ls',
    'nsenter -pt 1 id', 'nsenter -ut 1 id', 'nsenter -mnuit1 id', 'docker run --use 0 a id',
    'nsenter --net=/run/netns/blue ip a', 'docker run -p 80:80 nginx', 'docker run -lu0 a id', 'podman run -lu0 a id',
    'docker --config=/x volume create -u 0 v', 'docker container ls run -u 0', 'systemd-run --uid-range=0 id', 'systemd-run echo xpUser=root',
    // The command's own `-t…` is not nsenter's.
    'nsenter --net=/run/netns/blue ss -tlnp', 'nsenter --net=/x netstat -tulpn', 'nsenter -n tcpdump -tttt -i eth0',
    'nsenter --net=/x ss -t', 'nsenter -at', 'nsenter --targ= id',
  ]);
});

describe('the cost of reading a line of carriers', () => {
  // Each of these readers takes the rest of the line. Read once for every carrier on it, a
  // line of `cmd /c` took fifteen seconds.
  const line = (unit: string, chars: number): string => unit.repeat(Math.ceil(chars / unit.length));
  it.each([
    ['cmd', 'cmd /c '],
    ['PowerShell', 'pwsh -c '],
    ['Windows shells in turn', 'cmd /c pwsh -c sh -c '],
    ['script', 'flock script '],
    ['a wrapper with an operand', 'logsave a '],
    ['a binary not listed', 'unknownwrap -a rm '],
    ['sed', "sed 'e sed "],
  ])('grows with the line: %s', (_name, unit) => {
    const [small, large] = [line(unit, 1_250), line(unit, 5_000)];
    expect(growthRatio(() => classifyCommand(small), () => classifyCommand(large))).toBeLessThan(8);
  }, 60_000);

  // These grow faster than the line, up to what one decision may spend. The slowest line
  // of the fixtures takes about a second; the first of these took twelve and more.
  const daemon = (word: string): string => {
    let programs = '';
    for (let i = 0; programs.length < 2_600; i++) programs += `-x${i.toString(36)} `;
    return `start-stop-daemon -S ${programs}-- ${`-a ${word} `.repeat(30)}${`${word} `.repeat(200)}`;
  };
  const numbered = (unit: string): string => {
    let out = '';
    for (let i = 0; out.length < 4_980; i++) out += `${unit}${i} `;
    return out;
  };
  // Long words, which only a raised `--maxChars` lets in.
  it.each([
    ['a set of unclosed classes', "sed '/", '[[:', "' f"],
    ['a property of many names', 'systemd-run --', 'Exec', '!= ls'],
  ])('grows with the word: %s', (_name, before, unit, after) => {
    const [small, large] = [5_000, 20_000].map((chars) => before + line(unit, chars) + after);
    expect(growthRatio(() => classifyCommand(small), () => classifyCommand(large))).toBeLessThan(8);
  }, 60_000);

  it.each([
    ['many programs before many wrappers', daemon('nsenter')],
    ['the same, read as Windows too', `${daemon('flock')}'\\'`],
    ['a line that braces make longer', `foo ${'-a nsenter '.repeat(30)}nsenter${'{,}'.repeat(11)}`],
    ['start-stop-daemon', line('flock start-stop-daemon -S -x ', 5_000)],
    ['nsenter', line('nsenter -m ', 5_000)],
    ['nsenter with an unknown option', line('nsenter -zz ', 5_000)],
    ['systemd-run', line('systemd-run -p ', 5_000)],
    ['places that each hold a script', line("foo -a sed '1e id' ", 5_000)],
    ['exec', `foo ${line('exec -a ', 5_000)}`],
    ['PowerShell in each other', line('-enc -ok -wd powershell -S ', 5_000)],
    ['cmd.exe in ever new quoting', numbered("cmd /c ' -ok \\\\")],
    ['the same with more carriers', `-a -c ${numbered("cmd /c ' xargs -ok start-stop-daemon -S -x \\\\")}`],
  ])('is bounded: %s', (_name, command) => {
    expect(cpuMs(() => { classifyCommand(command); findForbiddenMatch(command); }, { samples: 2 })).toBeLessThan(3_000);
  }, 60_000);

  it('is not called safe when it holds more carriers than are read', () => {
    expect(classifyCommand(`${'flock start-stop-daemon '.repeat(9)}id`).class).toBe('destructive');
    expect(classifyCommand('start-stop-daemon -S -xa -xb -xc -xd -xe -xf -xg -xh').class).toBe('safe');
    expect(classifyCommand('start-stop-daemon -S -xa -xb -xc -xd -xe -xf -xg -xh -xi').class).toBe('destructive');
    expect(classifyCommand(`${'env -u cmd /c '.repeat(5)}dir`).class).not.toBe('safe');
    // One segment after another, each with a rest of its own. However many, they hide
    // nothing that stands behind them.
    const rests = Array.from({ length: 60 }, (_, i) => `cmd /c echo ${i}`).join('; ');
    expect(classifyCommand(rests).class).toBe('safe');
    expect(findForbiddenMatch(rests)).toBeNull();
    expect(findForbiddenMatch(`${rests}; cmd /c reboot`)).not.toBeNull();
    const script = Array.from({ length: 400 }, (_, i) => `cmd /c echo ${i}`).join('; ');
    expect(findForbiddenMatch(script)).toBeNull();
    // A line that is too much to read is refused, as by the other limits. In the first two
    // it is the last text of the line that is too much.
    expect(findForbiddenMatch(`${"x cmd /c 'a b' ".repeat(40)}cmd /c reboot`)).not.toBeNull();
    expect(findForbiddenMatch(`${'cmd /c foo '.repeat(46)}cmd /c reboot`)).not.toBeNull();
    expect(findForbiddenMatch(`${'x cmd /c foo '.repeat(60)}dir`)).not.toBeNull();
    expect(findForbiddenMatch(`${"cmd /c ' -ok \\\\".repeat(300)}; cmd /c reboot`)).not.toBeNull();
    // What earlier releases read is read behind any number of them.
    expect(findForbiddenMatch(`${'x cmd /c '.repeat(9)}pwsh -c reboot`)).not.toBeNull();
    expect(classifyCommand(daemon('nsenter')).class).toBe('destructive');
  });
});
