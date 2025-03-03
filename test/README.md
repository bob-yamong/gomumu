>[!NOTE]
>이 문서를 끝까지 읽고, 원하는 테스트를 만들어 풍부하게 해주세요. :grinning:
## 테스트 방법
테스트환경이 필요하시다면,
yamong@bob26-ubuntu-(1~8)에 접속후 **microk8s leave**를 하면  
단독 노드가 됩니다.

**환경설정 방법은 [이전단계의 README](https://github.com/bob-yamong/gomumu/tree/main?tab=readme-ov-file#poject-gomumu) 를 확인해주세요.**  
**정책파일 구조는 [노션 페이지를 참고해주세요](https://www.notion.so/persona-twotwo/Gomumu-1ab7b707f84e80609743fc2ae02bf02b?pvs=4#1ab7b707f84e806aa3e3f05d0800597a) :)**

로그는```kubectl logs yamong-(탭을치면 자동완성) -f``` 또는 **카프카**를 통해 확인할 수 있습니다.

테스트가 ~~성공이든 실패든~~ 완료되면 아래에 따라 이 폴더에 기록해주세요.


## 기본 폴더 구조
각 테스트는 1번 부터 순서대로 폴더를 생성해주세요.  
폴더의 구조및 파일 이름은 아래와 같이 구성해주세요.
```
1
├── policy.yaml
├── test-pod1.yaml
├── test-pod2.yaml
└── README.md
2
├── policy.yaml
├── test-pod.yaml
└── README.md
...
```
> [!CAUTION]
> 정책과 deployment의 이름은 폴더의 인덱스와 맞춰주세요.
> - ex) 1번폴더의 정책일 경우
> ```
> spec:
>   apiVersion: "v1alpha1"
>   name: "test1"
> ```
> - ex) 1번폴더의 deployment일 경우
> ```
> kind: Pod
>   metadata:
>   name: test1-1
> ```
> ```
> kind: Pod
>   metadata:
>   name: test1-2
> spec:
>  containers:
>  - name: test1-2
>  ...
>  containers:
>  - name: test1-2-1
>  ...
> ```

## README 구성
각 하위 폴더의 README는 하기 사항을 포함하여 작성해 주세요.

1. **테스트 요약**
   - 하기 테스트 목록을 그대로 표형식으로 작성해주세요.
2. **테스트 설명**
   - 테스트의 목적과 의미에 대한 설명해주세요.
   - ex) pod와 pod간의 네트워크 통신이 잘 수집되는지 체크하기 위함.  
     테스트는 test1-2번 pod에 접속하여 ```ping {test1 pod의 ip주소}```를 수행.  
     결과적으로 4개의 로그가 생성되었음. 전반적으로 잘 동작하는 것 같긴하나,  
      로그의 수가 정상적인지 파악이 필요함.
3. **로그 캡처**
   - **카프카 전체 캡처** 자신이 수행한 테스트의 로그 수를 보여주세요. 
   - ex)  
     <img width="494" alt="image" src="https://github.com/user-attachments/assets/674006a8-bc84-4a81-bbb6-7060d0ee4d35" />

   - **카프카 세부 캡처** 자신이 수행한 로그를 상세하게 캡처해주세요.
   - ex)
     <img width="897" alt="image" src="https://github.com/user-attachments/assets/1d547f72-c6b2-46b1-be3c-50f6748c0819" />

### 테스트 목록
**테스트 완료시 아래 표에 추가해주세요.**
- policy: lsm(f, n, p), tp, network
- constraint: namespace, labels, container, pod
- regex: 정책의 targetName
- 설명: 해당 테스트에 대한 개요  
       ex) pod와 pod간의 네트워크 통신이 잘 수집되는지 체크하기 위함.
- 테스트 결과  
    :o: 해당 테스트가 성공했을 때  
    :small_red_triangle: 해당 테스트가 동작하나, 로그해석에 어려움이 있을 시  
    :x: 해당 테스트 실패시

|번호|policy|constraint|regex|설명|테스트 결과|
|---|---|---|---|---|---|
|1|network|pod|test1|pod와 pod간의 네트워크 ping 1 -> 2|🔺|


