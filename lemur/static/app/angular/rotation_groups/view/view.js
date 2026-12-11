'use strict';

angular.module('lemur')

  .config(function config($stateProvider) {
    $stateProvider.state('rotation_groups', {
      url: '/rotation_groups',
      templateUrl: '/angular/rotation_groups/view/view.tpl.html',
      controller: 'RotationGroupsViewController'
    });
  })

  .controller('RotationGroupsViewController', function ($scope, $uibModal, RotationGroupApi, ngTableParams, toaster) {
    $scope.filter = {};
    $scope.rotationGroupsTable = new ngTableParams({
      page: 1,            // show first page
      count: 10,          // count per page
      sorting: {
        name: 'asc'       // initial sorting
      },
      filter: $scope.filter
    }, {
      total: 0,           // length of data
      getData: function ($defer, params) {
        RotationGroupApi.getList(params.url()).then(
          function (data) {
            params.total(data.total);
            $defer.resolve(data);
          }
        );
      }
    });

    $scope.remove = function (rotationGroup) {
      rotationGroup.remove().then(
        function () {
          $scope.rotationGroupsTable.reload();
        },
        function (response) {
          toaster.pop({
            type: 'error',
            title: rotationGroup.name,
            body: 'lemur-bad-request',
            bodyOutputType: 'directive',
            directiveData: response.data,
            timeout: 100000
          });
        }
      );
    };

    $scope.edit = function (rotationGroupId) {
      var uibModalInstance = $uibModal.open({
        animation: true,
        templateUrl: '/angular/rotation_groups/rotation_group/rotation_group.tpl.html',
        controller: 'RotationGroupEditController',
        size: 'lg',
        backdrop: 'static',
        resolve: {
          editId: function () {
            return rotationGroupId;
          }
        }
      });

      uibModalInstance.result.then(function () {
        $scope.rotationGroupsTable.reload();
      });
    };

    $scope.create = function () {
      var uibModalInstance = $uibModal.open({
        animation: true,
        controller: 'RotationGroupCreateController',
        templateUrl: '/angular/rotation_groups/rotation_group/rotation_group.tpl.html',
        size: 'lg',
        backdrop: 'static'
      });

      uibModalInstance.result.then(function () {
        $scope.rotationGroupsTable.reload();
      });
    };
  });
